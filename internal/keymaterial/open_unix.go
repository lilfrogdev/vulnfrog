//go:build unix

package keymaterial

import (
	"os"
	"syscall"
)

func openRegularFileReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
