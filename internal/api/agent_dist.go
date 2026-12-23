package api

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var agentBinaryContentTypes = map[string]string{
	"vulnfrog-agent-linux-amd64": "application/octet-stream",
	"vulnfrog-agent-linux-arm64": "application/octet-stream",
	"SHA256SUMS":                 "text/plain; charset=utf-8",
}

func (s *Server) handleAgentBinary(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	contentType, ok := agentBinaryContentTypes[name]
	if !ok || name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") || filepath.Base(name) != name {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	for _, dir := range s.agentBinaryDirs() {
		candidate := filepath.Join(dir, name)
		if dir == "" || !withinDir(dir, candidate) {
			continue
		}
		file, info, closeFn, err := openVerifiedAgentFile(dir, name)
		if err != nil {
			continue
		}

		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", contentType)
		http.ServeContent(w, r, name, info.ModTime(), file)
		closeFn()
		return
	}

	writeError(w, http.StatusNotFound, "not found")
}

func openVerifiedAgentFile(dir, name string) (*os.File, os.FileInfo, func(), error) {
	if dir == "" || name == "" {
		return nil, nil, nil, os.ErrNotExist
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	dirInfo, err := os.Stat(resolvedDir)
	if err != nil {
		return nil, nil, nil, err
	}
	if !dirInfo.IsDir() {
		return nil, nil, nil, os.ErrNotExist
	}
	root, err := os.OpenRoot(resolvedDir)
	if err != nil {
		return nil, nil, nil, err
	}
	linfo, err := root.Lstat(name)
	if err != nil {
		_ = root.Close()
		return nil, nil, nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() || linfo.Size() <= 0 {
		_ = root.Close()
		return nil, nil, nil, os.ErrNotExist
	}
	file, err := root.Open(name)
	if err != nil {
		_ = root.Close()
		return nil, nil, nil, err
	}
	closeFn := func() {
		_ = file.Close()
		_ = root.Close()
	}
	finfo, err := file.Stat()
	if err != nil {
		closeFn()
		return nil, nil, nil, err
	}
	if finfo.Mode()&os.ModeSymlink != 0 || !finfo.Mode().IsRegular() || finfo.Size() <= 0 || !os.SameFile(linfo, finfo) {
		closeFn()
		return nil, nil, nil, os.ErrNotExist
	}
	if runtime.GOOS != "windows" && finfo.Mode().Perm()&0o002 != 0 {
		closeFn()
		return nil, nil, nil, os.ErrNotExist
	}
	postInfo, err := root.Lstat(name)
	if err != nil {
		closeFn()
		return nil, nil, nil, err
	}
	if postInfo.Mode()&os.ModeSymlink != 0 || !postInfo.Mode().IsRegular() || !os.SameFile(finfo, postInfo) {
		closeFn()
		return nil, nil, nil, os.ErrNotExist
	}
	return file, finfo, closeFn, nil
}

func (s *Server) agentBinaryDirs() []string {
	if s.agentBinaryDir != "" {
		return []string{s.agentBinaryDir}
	}
	dirs := []string{"/var/lib/vulnfrog/agent-bin"}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	return dirs
}

func withinDir(dir, candidate string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(candidate))
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
