//go:build !linux

package pluginhost

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
)

func verifiedCommand(ctx context.Context, path string, _ *os.File, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Args[0] = filepath.Base(path)
	return cmd
}
