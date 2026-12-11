package launcher

import (
	"context"
	"os"
	"os/signal"
	"strconv"
	"syscall"
)

// NotifyStop returns a context canceled when the launcher or the system asks
// this process to stop: the launcher's stop pipe reaching end of file, a
// console interrupt, or a close, logoff or shutdown event.
func NotifyStop(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, stopSignals := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)

	val := os.Getenv(StopFDEnv)
	// Processes this one starts must not take the handle for their own.
	_ = os.Unsetenv(StopFDEnv)

	handle, err := strconv.ParseUint(val, 10, 64)
	if val == "" || err != nil || handle == 0 {
		return ctx, stopSignals
	}

	ctx, cancel := context.WithCancel(ctx)
	pipe := os.NewFile(uintptr(handle), "stop")

	go func() {
		// Any read error, end of file included, means the launcher closed the
		// pipe. Never closed here: a close would block behind the pending read.
		buf := make([]byte, 1)
		for {
			_, err := pipe.Read(buf)
			if err != nil {
				break
			}
		}

		cancel()
	}()

	return ctx, func() {
		cancel()
		stopSignals()
	}
}
