package api

import (
	"net/http"
	"os"
	"path/filepath"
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
		info, err := os.Lstat(candidate)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		file, err := os.Open(candidate)
		if err != nil {
			continue
		}

		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", contentType)
		http.ServeContent(w, r, name, info.ModTime(), file)
		file.Close()
		return
	}

	writeError(w, http.StatusNotFound, "not found")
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
