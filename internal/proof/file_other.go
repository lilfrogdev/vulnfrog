//go:build !unix

package proof

import "os"

func openRegularFileReadOnly(path string) (*os.File, error) {
	return os.Open(path)
}
