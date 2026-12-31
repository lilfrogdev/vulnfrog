//go:build !linux

package pluginhost

import (
	"errors"
	"os"
)

func publishDir(staged, live string, replacing bool) error {
	if !replacing {
		return os.Rename(staged, live)
	}
	backup := staged + ".old"
	if err := os.Rename(live, backup); err != nil {
		return err
	}
	if err := os.Rename(staged, live); err != nil {
		return errors.Join(err, os.Rename(backup, live))
	}
	return os.Rename(backup, staged)
}
