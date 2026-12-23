package bench

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func BenchmarkCollectLoadedLibraries(b *testing.B) {
	ctx := context.Background()
	procs := []models.ProcessInfo{{PID: 1, Comm: "init"}}
	pkgs, _ := collectors.CollectPackages(ctx)
	collect := func() {
		libs, err := collectors.CollectLoadedLibraries(ctx, procs, nil, nil, pkgs)
		if err != nil {
			msg := strings.ToLower(err.Error())
			if strings.Contains(msg, "unsupported") || strings.Contains(msg, "requires linux") {
				b.Skipf("CollectLoadedLibraries unsupported on %s: %v", runtime.GOOS, err)
			}
			var trunc interface{ IsTruncated() bool }
			if !(errors.As(err, &trunc) && trunc.IsTruncated()) && len(libs) == 0 {
				b.Fatalf("CollectLoadedLibraries failed on %s: %v", runtime.GOOS, err)
			}
		}
	}
	collect()
	b.ReportAllocs()
	for b.Loop() {
		collect()
	}
}
