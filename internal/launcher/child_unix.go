//go:build !windows

package launcher

import (
	"os"
	"os/exec"
	"syscall"
)

// minHealthFD is the lowest descriptor the health pipe may arrive on.
const minHealthFD = 3

// childPipes holds the launcher's ends of a child's pipes. On Unix the child is
// stopped with SIGTERM, so only the health pipe exists.
type childPipes struct{}

// attachPipes passes the health pipe to the child as fd 3 and returns the
// environment variables that name it.
func attachPipes(cmd *exec.Cmd, health *os.File) (*childPipes, []string, error) {
	cmd.ExtraFiles = []*os.File{health}

	return &childPipes{}, []string{HealthFDEnv + "=3"}, nil
}

// started releases the launcher's copies of the child's ends after Start.
func (*childPipes) started() {}

// close releases every pipe end the launcher still holds.
func (*childPipes) close() {}

// requestStop asks the child to shut down.
func (*childPipes) requestStop(proc *os.Process) error {
	//nolint:wrapcheck // callers ignore the error: the child may have exited
	return proc.Signal(syscall.SIGTERM)
}

// defaultExec replaces the launcher with the known-good binary.
var defaultExec = syscall.Exec
