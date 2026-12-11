//go:build !windows

package agent

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// socketTempDir returns a short directory even where macOS puts the test temp
// directory under /var/folders, since Unix socket paths are length-limited.
func socketTempDir() (string, error) {
	return os.MkdirTemp("/tmp", "t3mesh-") //nolint:wrapcheck // short socket path
}

func checkSocketAccess(t *testing.T, path string) {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o660 {
		t.Errorf("socket mode = %v", info.Mode())
	}

	var stat unix.Stat_t

	err = unix.Lstat(path, &stat)
	if err != nil {
		t.Fatal(err)
	}

	if int(stat.Gid) != os.Getegid() {
		t.Errorf("socket gid = %d, want %d", stat.Gid, os.Getegid())
	}
}
