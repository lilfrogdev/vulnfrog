//go:build linux

package ebpf

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maxResolvConfBytes = 64 << 10

type resolvFileVersion struct {
	dev, ino     uint64
	size         int64
	mtime, ctime syscall.Timespec
	mode         os.FileMode
	uid          uint32
}

type resolvConfVersion struct {
	links    [8]resolvFileVersion
	target   resolvFileVersion
	resolved string
}

func fileOwnerUID(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

func resolvVersion(info os.FileInfo) resolvFileVersion {
	st := info.Sys().(*syscall.Stat_t)
	return resolvFileVersion{dev: uint64(st.Dev), ino: st.Ino, size: info.Size(), mtime: st.Mtim, ctime: st.Ctim, mode: info.Mode(), uid: st.Uid}
}

func verifiedResolvConfVersion(path string, owner uint32) (resolvConfVersion, bool) {
	var version resolvConfVersion
	if !filepath.IsAbs(path) {
		dir, err := os.Getwd()
		if err != nil {
			return version, false
		}
		path = dir + "/" + path
	}
	// Resolve each component before processing ".." so directory links are verified too.
	dir, rest := "/", path
	hops := 0
	for rest != "" {
		var name string
		name, rest, _ = strings.Cut(rest, "/")
		switch name {
		case "", ".":
			continue
		case "..":
			dir = filepath.Dir(dir)
			continue
		}
		next := filepath.Join(dir, name)
		info, err := os.Lstat(next)
		if err != nil {
			return version, false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if hops == len(version.links) {
				return version, false
			}
			link := resolvVersion(info)
			if link.uid != owner {
				return version, false
			}
			version.links[hops] = link
			hops++
			dest, err := os.Readlink(next)
			if err != nil {
				return version, false
			}
			if filepath.IsAbs(dest) {
				dir = "/"
			}
			if rest != "" {
				dest += "/" + rest
			}
			rest = dest
			continue
		}
		if rest != "" {
			if !info.IsDir() {
				return version, false
			}
			dir = next
			continue
		}
		version.resolved = next
		version.target = resolvVersion(info)
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || version.target.uid != owner || info.Size() > maxResolvConfBytes {
			return version, false
		}
		current, err := os.Stat(path)
		return version, err == nil && os.SameFile(info, current) && version.target == resolvVersion(current)
	}
	return version, false
}

func ReadVerifiedResolvConfNameservers(path string) []string {
	return readVerifiedResolvConfNameserversWithOwner(path, 0)
}

func readVerifiedResolvConfNameserversWithOwner(path string, owner uint32) []string {
	version, ok := verifiedResolvConfVersion(path, owner)
	if !ok {
		return nil
	}
	servers, ok := readResolvConfVersion(path, owner, version)
	if !ok {
		return nil
	}
	return servers
}

func readResolvConfVersion(path string, owner uint32, version resolvConfVersion) ([]string, bool) {
	f, err := os.OpenFile(version.resolved, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || resolvVersion(info) != version.target {
		return nil, false
	}
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(info, current) {
		return nil, false
	}
	content, err := io.ReadAll(io.LimitReader(f, maxResolvConfBytes))
	if err != nil || int64(len(content)) != info.Size() {
		return nil, false
	}
	if after, ok := verifiedResolvConfVersion(path, owner); !ok || after != version {
		return nil, false
	}
	return ParseResolvConfNameservers(string(content)), true
}
