//go:build !unix

package keymaterial

import "os"

func openRegularFileReadOnly(path string) (*os.File, error) {
	return os.Open(path)
}
