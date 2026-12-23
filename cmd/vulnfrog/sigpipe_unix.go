//go:build unix

package main

import (
	"os/signal"
	"syscall"
)

func ignoreSIGPIPE() func() {
	signal.Ignore(syscall.SIGPIPE)
	return func() { signal.Reset(syscall.SIGPIPE) }
}
