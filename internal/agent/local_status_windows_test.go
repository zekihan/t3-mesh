package agent

import (
	"os"
	"testing"
)

func socketTempDir() (string, error) {
	return os.MkdirTemp("", "t3mesh-") //nolint:wrapcheck // removed by the caller
}

// checkSocketAccess checks the socket file only: access comes from the
// directory's ACL, which the installer sets.
func checkSocketAccess(t *testing.T, path string) {
	t.Helper()

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode()&os.ModeSocket == 0 {
		t.Errorf("socket mode = %v", info.Mode())
	}
}
