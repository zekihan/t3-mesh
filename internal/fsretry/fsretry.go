// Package fsretry renames and reads files the way the agent's atomic writes
// need on every platform. On Windows a rename over a file, or a read of it,
// fails while another handle has it open without delete sharing (another
// reader, an antivirus scan, a search indexer), so both retry briefly there.
// Elsewhere they are os.Rename and os.ReadFile.
package fsretry

import (
	"os"
	"time"
)

const (
	retryFor   = 2 * time.Second
	retryDelay = 10 * time.Millisecond
)

// Rename renames oldpath to newpath, replacing newpath.
func Rename(oldpath, newpath string) error {
	return retry(func() error { return os.Rename(oldpath, newpath) })
}

// ReadFile reads the named file.
func ReadFile(name string) ([]byte, error) {
	var data []byte

	err := retry(func() error {
		var err error

		data, err = os.ReadFile(name)

		return err //nolint:wrapcheck // the os error already names the path
	})

	return data, err
}

func retry(op func() error) error {
	deadline := time.Now().Add(retryFor)

	for {
		err := op()
		if err == nil || !transient(err) || time.Now().After(deadline) {
			return err
		}

		<-time.After(retryDelay)
	}
}
