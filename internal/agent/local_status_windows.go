package agent

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

// DefaultStatusSocket returns the installed agent's local socket path.
func DefaultStatusSocket() string {
	return filepath.Join(programData(), "t3-mesh", "run", "agent.sock")
}

// programData returns %ProgramData%, which holds the agent's files.
func programData() string {
	dir := os.Getenv("ProgramData")
	if dir == "" {
		return `C:\ProgramData`
	}

	return dir
}

// setSocketPermissions does nothing: the socket inherits the ACL of its
// directory, which the installer grants to the service and the installing user.
func setSocketPermissions(string) error { return nil }

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, windows.WSAECONNREFUSED)
}
