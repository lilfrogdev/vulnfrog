package externalscan

import (
	"context"
	"time"
)

func deadlineOf(ctx context.Context) time.Time {
	deadline, _ := ctx.Deadline()
	return deadline
}

func nowPlus(d time.Duration) time.Time { return time.Now().Add(d) }
