//go:build unix

package main

import (
	"os"
	"syscall"
)

// writeExecutableFile holds ForkLock for reading so parallel exec forks cannot inherit the write fd (ETXTBSY).
func writeExecutableFile(path string, content []byte) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(path, content, 0o755)
}
