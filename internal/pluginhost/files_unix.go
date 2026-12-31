//go:build unix

package pluginhost

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"golang.org/x/sys/unix"
)

func lockDir(path string) (func(), error) {
	fd, err := releaseverify.OpenDirNoFollow(path)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		releaseverify.CloseFD(fd)
		return nil, err
	}
	return func() { releaseverify.CloseFD(fd) }, nil
}

func checkDir(path string) error {
	fd, err := releaseverify.OpenDirNoFollow(path)
	releaseverify.CloseFD(fd)
	return err
}

func openLocalFile(path string) (*os.File, error) {
	dir, err := releaseverify.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer releaseverify.CloseFD(dir)
	return releaseverify.OpenFileAtNoFollow(dir, filepath.Base(path), os.O_RDONLY, 0)
}

func openBinary(root, name, bin string, trust releaseverify.FileTrustOptions) (*os.File, error) {
	base, err := releaseverify.OpenDirNoFollow(root)
	if err != nil {
		return nil, err
	}
	defer releaseverify.CloseFD(base)
	dir, err := releaseverify.OpenDirAtNoFollow(base, name)
	if err != nil {
		return nil, err
	}
	defer releaseverify.CloseFD(dir)
	if trust.EnforceOwnership {
		for _, fd := range []int{base, dir} {
			var st syscall.Stat_t
			if err := syscall.Fstat(fd, &st); err != nil {
				return nil, err
			}
			if st.Uid != 0 || st.Mode&0o022 != 0 {
				return nil, errors.New("untrusted plugin directory ownership or mode")
			}
		}
	}
	return releaseverify.OpenFileAtNoFollow(dir, bin, os.O_RDONLY, 0)
}

func rootOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}
