package main

import (
	"os"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, in *os.File, out, errOut *os.File) int {
	for _, arg := range args {
		if arg == "--vulnfrog-plugin-rpc" {
			return serveRPC(in, out, errOut)
		}
	}
	return runPluginCLI(args, out, errOut)
}
