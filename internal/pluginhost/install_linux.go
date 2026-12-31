//go:build linux

package pluginhost

import (
	"os"

	"golang.org/x/sys/unix"
)

func publishDir(staged, live string, replacing bool) error {
	if !replacing {
		return os.Rename(staged, live)
	}
	return unix.Renameat2(unix.AT_FDCWD, staged, unix.AT_FDCWD, live, unix.RENAME_EXCHANGE)
}
