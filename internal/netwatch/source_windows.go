package netwatch

import (
	"context"
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The IP Helper notification callback. Windows allows a limited number of Go
// callbacks per process, so one is created and shared by every subscription.
var (
	notifyOnce     sync.Once
	notifyCallback uintptr
	notifyMu       sync.Mutex
	notifySubs     = map[chan struct{}]struct{}{}
)

func notified(uintptr, uintptr, uintptr) uintptr {
	notifyMu.Lock()
	defer notifyMu.Unlock()

	for ch := range notifySubs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}

	return 0
}

// openSource subscribes to interface, unicast address and route changes through
// the IP Helper API.
func openSource(ctx context.Context) (<-chan struct{}, error) {
	notifyOnce.Do(func() { notifyCallback = windows.NewCallback(notified) })

	out := make(chan struct{}, 1)

	notifyMu.Lock()
	notifySubs[out] = struct{}{}
	notifyMu.Unlock()

	var handles []windows.Handle

	stop := func() {
		for _, h := range handles {
			_ = windows.CancelMibChangeNotify2(h) //nolint:errcheck // nothing left to stop
		}

		notifyMu.Lock()
		delete(notifySubs, out)
		close(out)
		notifyMu.Unlock()
	}

	for _, sub := range []struct {
		register func(uint16, uintptr, unsafe.Pointer, bool, *windows.Handle) error
		name     string
	}{
		{windows.NotifyIpInterfaceChange, "interface"},
		{windows.NotifyUnicastIpAddressChange, "address"},
		{windows.NotifyRouteChange2, "route"},
	} {
		var handle windows.Handle

		err := sub.register(windows.AF_UNSPEC, notifyCallback, nil, false, &handle)
		if err != nil {
			stop()

			return nil, fmt.Errorf("subscribe to %s changes: %w", sub.name, err)
		}

		handles = append(handles, handle)
	}

	context.AfterFunc(ctx, stop)

	return out, nil
}
