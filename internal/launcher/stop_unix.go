//go:build !windows

package launcher

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// NotifyStop returns a context canceled when the launcher or the system asks
// this process to stop: SIGTERM or an interrupt.
func NotifyStop(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, syscall.SIGTERM, os.Interrupt)
}
