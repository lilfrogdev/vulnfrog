//go:build !unix

package analyzer

import "os"

func openRegularFileReadOnly(path string) (*os.File, error) {
	return os.Open(path)
}
