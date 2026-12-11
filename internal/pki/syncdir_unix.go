//go:build !windows

package pki

import (
	"fmt"
	"os"
)

// syncDir flushes dir so a rename into it survives a crash.
func syncDir(dir string) error {
	dirFile, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("pki: open dir: %w", err)
	}

	defer func() { _ = dirFile.Close() }()

	err = dirFile.Sync()
	if err != nil {
		return fmt.Errorf("pki: sync dir: %w", err)
	}

	return nil
}
