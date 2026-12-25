package api

import (
	"io"

	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

var apiTestDBTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) {
	return sqlite.Open(path)
})
