package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const usageText = `usage: vulnfrog-migrate <wazuh|sigma|falco|datadog|version|help> [flags]

Commands:
  wazuh    Migrate Wazuh agents from an API or offline JSON export
  sigma    Convert Sigma YAML rules to VulnFrog detection rules
  falco    Convert Falco YAML rules to VulnFrog detection rules
  datadog  Migrate Datadog log archives to normalized VulnFrog JSONL
  version  Print migrator version and build info
  help     Show this help

Run "vulnfrog-migrate <command> --help" for command flags.
`

type migratorApp struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	app := &migratorApp{stdin: stdin, stdout: stdout, stderr: stderr}
	if len(args) == 0 {
		return app.usagef("usage: vulnfrog-migrate <wazuh|sigma|falco|datadog|version|help> [flags]")
	}
	switch args[0] {
	case "wazuh":
		return app.cmdWazuh(args[1:])
	case "sigma":
		return app.cmdSigma(args[1:])
	case "falco":
		return app.cmdFalco(args[1:])
	case "datadog":
		return app.cmdDatadog(args[1:])
	case "version", "--version", "-version":
		return app.cmdVersion(args[1:])
	case "help", "--help", "-h":
		_, _ = io.WriteString(stdout, usageText)
		return 0
	default:
		return app.usagef("unknown command %q", args[0])
	}
}

func (a *migratorApp) errf(format string, args ...any) int {
	fmt.Fprintf(a.stderr, "vulnfrog-migrate: "+format+"\n", args...)
	return 1
}

func (a *migratorApp) usagef(format string, args ...any) int {
	fmt.Fprintf(a.stderr, "vulnfrog-migrate: "+format+"\n", args...)
	return 2
}

func (a *migratorApp) emitJSON(v any, errCtx string) int {
	if err := writeJSONOut(a.stdout, v); err != nil {
		if errCtx == "" {
			return a.errf("%v", err)
		}
		return a.errf("%s: %v", errCtx, err)
	}
	return 0
}

func (a *migratorApp) cmdVersion(args []string) int {
	fs := flag.NewFlagSet("vulnfrog-migrate version", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	jsonFlag := fs.Bool("json", false, "emit JSON instead of a report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return a.usagef("version takes no arguments")
	}
	out := struct {
		Version           string `json:"version"`
		Commit            string `json:"commit"`
		BuildDate         string `json:"build_date"`
		FIPSBuild         bool   `json:"fips_build"`
		FIPSEnabled       bool   `json:"fips_enabled"`
		FIPSEnforced      bool   `json:"fips_enforced"`
		FIPSModuleVersion string `json:"fips_module_version"`
	}{
		Version:           version.Version,
		Commit:            version.Commit,
		BuildDate:         version.BuildDate,
		FIPSBuild:         version.IsFIPS(),
		FIPSEnabled:       version.FIPSEnabled(),
		FIPSEnforced:      version.FIPSEnforced(),
		FIPSModuleVersion: version.FIPSModuleVersion(),
	}
	if *jsonFlag {
		return a.emitJSON(out, "encode version")
	}
	fmt.Fprintf(a.stdout, "vulnfrog-migrate %s (commit %s, built %s, fips=%t, fips_enabled=%t, fips_enforced=%t, fips_module_version=%s)\n",
		out.Version, out.Commit, out.BuildDate, out.FIPSBuild, out.FIPSEnabled, out.FIPSEnforced, out.FIPSModuleVersion)
	return 0
}

func writeJSONOut(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func sanitizeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("path is required")
	}
	f, err := openRegularFile(trimmed)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if fi.Size() > limit {
		return nil, fmt.Errorf("%q exceeds %d byte limit", trimmed, limit)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%q exceeds %d byte limit", trimmed, limit)
	}
	return raw, nil
}

func openRegularFile(path string) (*os.File, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("path is required")
	}
	f, err := openNoFollow(trimmed)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil {
		_ = f.Close()
		return nil, err
	} else if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%q must be a regular file", trimmed)
	}
	return f, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	clean := filepath.Clean(path)
	if info, err := os.Lstat(clean); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink %q", clean)
	}
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, clean); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
