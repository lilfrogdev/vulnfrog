//go:build unix

package api

import (
	"os"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
)

type agentMirrorHandle struct {
	fd int
}

func openMirrorRoot(rawPath string) (*agentMirrorHandle, error) {
	fd, err := releaseverify.OpenDirNoFollow(rawPath)
	if err != nil {
		return nil, err
	}
	return &agentMirrorHandle{fd: fd}, nil
}

func openMirrorSubdir(parent *agentMirrorHandle, name string) (*agentMirrorHandle, error) {
	if parent == nil || parent.fd < 0 {
		return nil, os.ErrNotExist
	}
	fd, err := releaseverify.OpenDirAtNoFollow(parent.fd, name)
	if err != nil {
		return nil, err
	}
	return &agentMirrorHandle{fd: fd}, nil
}

func openMirrorRegularFile(dir *agentMirrorHandle, name string) (*os.File, os.FileInfo, error) {
	if dir == nil || dir.fd < 0 {
		return nil, nil, os.ErrNotExist
	}
	return releaseverify.OpenRegularFileAtNoFollow(dir.fd, name)
}

func closeMirrorHandle(handle *agentMirrorHandle) {
	if handle == nil || handle.fd < 0 {
		return
	}
	releaseverify.CloseFD(handle.fd)
	handle.fd = -1
}
