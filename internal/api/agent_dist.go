package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const agentMirrorMetadataLimit = 4 << 10

var agentBinaryContentTypes = map[string]string{
	"vulnfrog-agent-linux-amd64": "application/octet-stream",
	"vulnfrog-agent-linux-arm64": "application/octet-stream",
	"SHA256SUMS":                 "text/plain; charset=utf-8",
	"SHA256SUMS.sig":             "application/octet-stream",
	"SHA256SUMS.sigstore.json":   "application/json",
}

type agentMirrorSelection struct {
	root       *agentMirrorHandle
	active     *agentMirrorHandle
	generation string
	sumsInfo   os.FileInfo
}

func (m *agentMirrorSelection) Close() {
	if m == nil {
		return
	}
	if m.active != nil && m.active != m.root {
		closeMirrorHandle(m.active)
	}
	if m.root != nil {
		closeMirrorHandle(m.root)
	}
}

func (s *Server) selectAgentMirror() *agentMirrorSelection {
	return selectAgentMirrorFromDirs(s.agentBinaryDirs())
}

func selectAgentMirrorFromDirs(dirs []string) *agentMirrorSelection {
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		root, err := openMirrorRoot(dir)
		if err != nil {
			continue
		}
		if sel := selectGenerationMirror(root); sel != nil {
			return sel
		}
		file, info, err := openMirrorRegularFile(root, "SHA256SUMS")
		if err == nil {
			_ = file.Close()
			return &agentMirrorSelection{root: root, active: root, sumsInfo: info}
		}
		closeMirrorHandle(root)
	}
	return nil
}

func selectGenerationMirror(root *agentMirrorHandle) *agentMirrorSelection {
	file, _, err := openMirrorRegularFile(root, "current.json")
	if err != nil {
		return nil
	}
	data, readErr := releaseverify.ReadAllBounded(file, agentMirrorMetadataLimit)
	_ = file.Close()
	if readErr != nil {
		return nil
	}
	var pointer struct {
		Generation string `json:"generation"`
	}
	if json.Unmarshal(data, &pointer) != nil || releaseverify.ValidateGenerationID(pointer.Generation) != nil {
		return nil
	}
	releases, err := openMirrorSubdir(root, "releases")
	if err != nil {
		return nil
	}
	gen, err := openMirrorSubdir(releases, pointer.Generation)
	closeMirrorHandle(releases)
	if err != nil {
		return nil
	}
	sumsFile, info, err := openMirrorRegularFile(gen, "SHA256SUMS")
	if err != nil {
		closeMirrorHandle(gen)
		return nil
	}
	_ = sumsFile.Close()
	return &agentMirrorSelection{
		root:       root,
		active:     gen,
		generation: pointer.Generation,
		sumsInfo:   info,
	}
}

func openAgentGenerationFile(root *agentMirrorHandle, generation, name string) (*os.File, os.FileInfo, error) {
	if releaseverify.ValidateGenerationID(generation) != nil {
		return nil, nil, os.ErrNotExist
	}
	releases, err := openMirrorSubdir(root, "releases")
	if err != nil {
		return nil, nil, err
	}
	gen, err := openMirrorSubdir(releases, generation)
	closeMirrorHandle(releases)
	if err != nil {
		return nil, nil, err
	}
	file, info, err := openMirrorRegularFile(gen, name)
	closeMirrorHandle(gen)
	return file, info, err
}

func serveAgentBinaryFile(w http.ResponseWriter, r *http.Request, name, contentType, generation string, info os.FileInfo, file *os.File) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", contentType)
	if generation != "" {
		w.Header().Set("X-Vulnfrog-Mirror-Generation", generation)
	}
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func parseAgentGenerationQuery(r *http.Request) (string, bool, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", false, false
	}
	values, ok := query["gen"]
	if !ok {
		return "", false, true
	}
	if len(values) != 1 || values[0] == "" || releaseverify.ValidateGenerationID(values[0]) != nil {
		return "", true, true
	}
	return values[0], true, true
}

func (s *Server) handleAgentBinary(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	contentType, ok := agentBinaryContentTypes[name]
	if !ok || name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") || filepath.Base(name) != name {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	generation, genRequested, queryOK := parseAgentGenerationQuery(r)
	if !queryOK || (genRequested && generation == "") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if sel := s.selectAgentMirror(); sel != nil {
		defer sel.Close()
		if genRequested {
			file, info, err := openAgentGenerationFile(sel.root, generation, name)
			if err != nil {
				writeError(w, http.StatusNotFound, "not found")
				return
			}
			defer file.Close()
			serveAgentBinaryFile(w, r, name, contentType, generation, info, file)
			return
		}
		file, info, err := openMirrorRegularFile(sel.active, name)
		if err != nil {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		defer file.Close()
		serveAgentBinaryFile(w, r, name, contentType, sel.generation, info, file)
		return
	}
	if genRequested {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	for _, dir := range s.agentBinaryDirs() {
		if dir == "" {
			continue
		}
		root, err := openMirrorRoot(dir)
		if err != nil {
			continue
		}
		file, info, err := openMirrorRegularFile(root, name)
		if err != nil {
			closeMirrorHandle(root)
			continue
		}
		serveAgentBinaryFile(w, r, name, contentType, "", info, file)
		_ = file.Close()
		closeMirrorHandle(root)
		return
	}
	writeError(w, http.StatusNotFound, "not found")
}

func (s *Server) handleAgentVersion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	sel := s.selectAgentMirror()
	if sel == nil {
		writeAgentVersionJSON(w, r, http.StatusNotFound, map[string]string{"error": "agent mirror not populated"})
		return
	}
	defer sel.Close()

	resp := releaseverify.AgentVersionResponse{
		Generation: sel.generation,
	}
	if parsed, err := version.ParseSemver(version.Version); err == nil {
		resp.Version = parsed.ExactTag()
	} else {
		resp.Version = strings.TrimSpace(version.Version)
	}
	resp.VersionSource = "server"

	var publishedAt time.Time
	if file, _, err := openMirrorRegularFile(sel.active, "agent-mirror.json"); err == nil {
		data, readErr := releaseverify.ReadAllBounded(file, agentMirrorMetadataLimit)
		_ = file.Close()
		if readErr == nil {
			var manifest releaseverify.MirrorManifest
			if json.Unmarshal(data, &manifest) == nil {
				if parsed, err := version.ParseSemver(manifest.Version); err == nil {
					resp.Version = parsed.ExactTag()
					resp.VersionSource = "manifest"
					if parsedTime, err := time.Parse(time.RFC3339, manifest.PublishedAt); err == nil {
						publishedAt = parsedTime.UTC()
					}
				}
			}
		}
	}
	if publishedAt.IsZero() {
		publishedAt = sel.sumsInfo.ModTime().UTC()
	}
	resp.PublishedAt = publishedAt.Format(time.RFC3339)
	if file, _, err := openMirrorRegularFile(sel.active, "SHA256SUMS.sig"); err == nil {
		_ = file.Close()
		resp.SignedECDSA = true
	}
	if file, _, err := openMirrorRegularFile(sel.active, "SHA256SUMS.sigstore.json"); err == nil {
		_ = file.Close()
		resp.SignedCosign = true
	}
	writeAgentVersionJSON(w, r, http.StatusOK, resp)
}

func writeAgentVersionJSON(w http.ResponseWriter, r *http.Request, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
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
