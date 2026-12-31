package pluginhost

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

func verifiedCommand(ctx context.Context, path string, verified *os.File, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	cmd.Args[0] = filepath.Base(path)
	cmd.ExtraFiles = []*os.File{verified}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != syscall.ESRCH {
			return err
		}
		return os.ErrProcessDone
	}
	return cmd
}
