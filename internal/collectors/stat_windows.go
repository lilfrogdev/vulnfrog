//go:build windows

package collectors

import "os"

func fimOwner(os.FileInfo) (int, int) {
	return 0, 0
}

func fileInode(os.FileInfo) uint64 {
	return 0
}
