//go:build !windows

package agent

import (
	"errors"
	"os"
	"runtime"
	"syscall"
)

const statusSocketMode = 0o660

// DefaultStatusSocket returns the installed agent's local socket path.
func DefaultStatusSocket() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/t3-mesh/agent.sock"
	}

	return "/run/t3-mesh/agent.sock"
}

// setSocketPermissions opens the socket to the service group.
func setSocketPermissions(path string) error {
	err := os.Chown(path, -1, os.Getegid())
	if err != nil {
		return err //nolint:wrapcheck // listenStatus adds context
	}

	//nolint:gosec // group access is how login users in the service group query status
	return os.Chmod(path, statusSocketMode) //nolint:wrapcheck // listenStatus adds context
}

func isConnRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
