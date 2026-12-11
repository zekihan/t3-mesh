package netwatch

import (
	"context"
	"testing"
	"time"
)

// Two subscriptions share the one callback, and each channel closes when its
// context ends.
func TestOpenSourceSubscribesAndCloses(t *testing.T) {
	ctx1, cancel1 := context.WithCancel(t.Context())
	ctx2, cancel2 := context.WithCancel(t.Context())

	defer cancel2()

	ch1, err := openSource(ctx1)
	if err != nil {
		t.Fatal(err)
	}

	ch2, err := openSource(ctx2)
	if err != nil {
		t.Fatal(err)
	}

	cancel1()

	waitClosed(t, ch1)

	cancel2()

	waitClosed(t, ch2)
}

func waitClosed(t *testing.T, ch <-chan struct{}) {
	t.Helper()

	timeout := time.After(5 * time.Second)

	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-timeout:
			t.Fatal("channel not closed after cancel")
		}
	}
}
