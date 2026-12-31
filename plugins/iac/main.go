package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "iac" {
		args = args[1:]
	}
	if len(args) == 1 && args[0] == "--vulnfrog-plugin-rpc" {
		if err := serve(in, out); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	var req request
	fs := flag.NewFlagSet("iac", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&req.Path, "path", "", "local directory or file")
	fs.StringVar(&req.Root, "root", "", "allowed root directory")
	fs.StringVar(&req.Format, "format", "json", "json or sarif")
	asJSON := fs.Bool("json", false, "write JSON")
	csv := fs.String("checks", "", "comma-separated checks: tf-aws,tf-gcp,tf-azure,k8s")
	showVersion := fs.Bool("version", false, "print plugin version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintln(out, "iac", version)
		return 0
	}
	if fs.NArg() > 0 || req.Path == "" || req.Format == "" || *asJSON && req.Format != "json" {
		fs.Usage()
		return 2
	}
	if *csv != "" {
		req.Checks = strings.Split(*csv, ",")
	}
	result, err := execute(req, maxScanBytes)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func execute(req request, limit int) (any, error) {
	result, err := scan(req, limit)
	if err != nil {
		return nil, err
	}
	if req.Format == "sarif" {
		return result.sarif(), nil
	}
	return result, nil
}
