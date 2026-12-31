package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/vex"
)

type cliArgs struct {
	source       string
	version      string
	sbomDir      string
	timestamp    string
	output       string
	validateOnly string
	help         bool
}

var longOptions = []string{"help", "source", "version", "sbom-dir", "timestamp", "output", "validate-only"}

func resolveOption(name string) (string, error) {
	for _, option := range longOptions {
		if option == name {
			return option, nil
		}
	}
	var matches []string
	for _, option := range longOptions {
		if strings.HasPrefix(option, name) {
			matches = append(matches, option)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("ambiguous option: --%s could match %s", name, "--"+strings.Join(matches, ", --"))
	}
	return "", fmt.Errorf("unrecognized arguments: --%s", name)
}

func parseArgs(raw []string) (cliArgs, error) {
	args := cliArgs{source: "security/vex.json"}
	var positionals []string
	for i := 0; i < len(raw); i++ {
		arg := raw[i]
		if arg == "--" {
			positionals = append(positionals, raw[i+1:]...)
			break
		}
		if arg == "-h" || arg == "--help" {
			args.help = true
			return args, nil
		}
		if strings.HasPrefix(arg, "--") {
			name, value, hasValue := strings.Cut(arg[2:], "=")
			resolved, err := resolveOption(name)
			if err != nil {
				return cliArgs{}, err
			}
			if resolved == "help" {
				if hasValue {
					return cliArgs{}, errors.New("argument --help: ignored explicit argument '" + value + "'")
				}
				args.help = true
				return args, nil
			}
			if !hasValue {
				if i+1 >= len(raw) || (strings.HasPrefix(raw[i+1], "-") && raw[i+1] != "-") {
					return cliArgs{}, fmt.Errorf("argument --%s: expected one argument", resolved)
				}
				value = raw[i+1]
				i++
			}
			switch resolved {
			case "source":
				args.source = value
			case "version":
				args.version = value
			case "sbom-dir":
				args.sbomDir = value
			case "timestamp":
				args.timestamp = value
			case "output":
				args.output = value
			case "validate-only":
				args.validateOnly = value
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			return cliArgs{}, fmt.Errorf("unrecognized arguments: %s", arg)
		}
		positionals = append(positionals, arg)
	}
	if len(positionals) > 0 {
		return cliArgs{}, fmt.Errorf("unrecognized arguments: %s", strings.Join(positionals, " "))
	}
	return args, nil
}

func usage() string {
	return "usage: generate-vex.sh [-h] [--source SOURCE] [--version VERSION]\n" +
		"                       [--sbom-dir SBOM_DIR] [--timestamp TIMESTAMP]\n" +
		"                       [--output OUTPUT] [--validate-only VALIDATE_ONLY]\n"
}

func printHelp() {
	fmt.Print(usage())
	fmt.Print("\noptions:\n")
	fmt.Print("  -h, --help            show this help message and exit\n")
	fmt.Print("  --source SOURCE\n")
	fmt.Print("  --version VERSION\n")
	fmt.Print("  --sbom-dir SBOM_DIR\n")
	fmt.Print("  --timestamp TIMESTAMP\n")
	fmt.Print("  --output OUTPUT\n")
	fmt.Print("  --validate-only VALIDATE_ONLY\n")
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "generate-vex: %v\n", err)
	os.Exit(1)
}

func main() {
	args, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprint(os.Stderr, usage())
		fmt.Fprintf(os.Stderr, "generate-vex.sh: error: %v\n", err)
		os.Exit(2)
	}
	if args.help {
		printHelp()
		return
	}
	workDir := os.Getenv("VEXGEN_WORKDIR")
	if args.validateOnly != "" {
		if err := vex.ValidateReleaseVEXFile(args.validateOnly, workDir); err != nil {
			fail(err)
		}
		return
	}
	result, err := vex.GenerateReleaseVEX(vex.ReleaseOptions{
		Source:    args.source,
		Version:   args.version,
		SBOMDir:   args.sbomDir,
		Timestamp: args.timestamp,
		Output:    args.output,
		WorkDir:   workDir,
	})
	if err != nil {
		fail(err)
	}
	if !result.Written {
		fmt.Printf("generate-vex: 0 reviewed VEX statements apply to %s; omitting OpenVEX artifact per evidence-backed VEX policy.\n", result.Tag)
	}
}
