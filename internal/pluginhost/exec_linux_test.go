package pluginhost

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
)

func TestVerifiedDescriptorSurvivesPathReplacement(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "demo")
	requireOK(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "run")
	program := []byte("#!/bin/sh\nprintf original")
	requireOK(t, os.WriteFile(path, program, 0o755))
	open := func() (*os.File, error) {
		return openAndVerifyBinary(root, "demo", "run", shaHex(program), releaseverify.FileTrustOptions{})
	}
	f, err := open()
	requireOK(t, err)
	defer f.Close()
	old := filepath.Join(dir, "original")
	requireOK(t, os.Rename(path, old))
	requireOK(t, os.WriteFile(path, []byte("#!/bin/sh\nprintf replacement"), 0o755))
	cmd := verifiedCommand(t.Context(), path, f, nil)
	var out bytes.Buffer
	cmd.Stdout = &out
	requireOK(t, cmd.Start())
	requireOK(t, f.Close())
	requireOK(t, cmd.Wait())
	if out.String() != "original" {
		t.Fatalf("executed replacement %q", out.String())
	}
	requireOK(t, os.Remove(path))
	requireOK(t, os.Symlink(old, path))
	if f, err := open(); err == nil {
		f.Close()
		t.Fatal("followed binary symlink")
	}
	requireOK(t, os.Remove(path))
	requireOK(t, os.Rename(old, path))
	for _, mode := range []os.FileMode{0o644, 0o757, os.ModeSetuid | 0o755, os.ModeSetgid | 0o755} {
		requireOK(t, os.Chmod(path, mode))
		if f, err := open(); err == nil {
			f.Close()
			t.Fatalf("executed unsafe file mode %v", mode)
		}
	}
	requireOK(t, os.Chmod(path, 0o755))
	requireOK(t, os.Rename(dir, dir+".old"))
	requireOK(t, os.Symlink(dir+".old", dir))
	if f, err := open(); err == nil {
		f.Close()
		t.Fatal("followed directory symlink")
	}
}
