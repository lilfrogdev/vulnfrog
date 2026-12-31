//go:build !unix

package main

import "os"

func writeExecutableFile(path string, content []byte) error {
	return os.WriteFile(path, content, 0o755)
}
