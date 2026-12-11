package launcher

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/windows"
)

// minHealthFD is the lowest handle value the health pipe may arrive on.
const minHealthFD = 1

// ErrRelaunch is returned by Run on Windows after a promotion: a process
// cannot replace its own image, so the launcher exits and the service manager
// starts the binary known-good now points at.
var ErrRelaunch = errors.New("promoted; restart to run the new known-good launcher")

// childPipes holds the launcher's ends of a child's pipes. Windows has no
// SIGTERM, so the child is asked to stop by closing the stop pipe. A launcher
// that dies closes it too, so the child never outlives its launcher.
type childPipes struct {
	stopR *os.File
	stopW *os.File
}

// attachPipes makes the health pipe and the read end of a new stop pipe
// inheritable by this child only and returns the environment variables that
// carry their handle values.
func attachPipes(cmd *exec.Cmd, health *os.File) (*childPipes, []string, error) {
	stopR, stopW, err := os.Pipe()
	if err != nil {
		return nil, nil, fmt.Errorf("launcher: create stop pipe: %w", err)
	}

	pipes := &childPipes{stopR: stopR, stopW: stopW}

	for _, f := range []*os.File{health, stopR} {
		err = windows.SetHandleInformation(
			windows.Handle(f.Fd()),
			windows.HANDLE_FLAG_INHERIT,
			windows.HANDLE_FLAG_INHERIT,
		)
		if err != nil {
			pipes.close()

			return nil, nil, fmt.Errorf("launcher: make pipe inheritable: %w", err)
		}
	}

	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}

	cmd.SysProcAttr.AdditionalInheritedHandles = append(
		cmd.SysProcAttr.AdditionalInheritedHandles,
		syscall.Handle(health.Fd()),
		syscall.Handle(stopR.Fd()),
	)

	return pipes, []string{
		HealthFDEnv + "=" + strconv.FormatUint(uint64(health.Fd()), 10),
		StopFDEnv + "=" + strconv.FormatUint(uint64(stopR.Fd()), 10),
	}, nil
}

// started releases the launcher's copy of the stop pipe's read end.
func (pipes *childPipes) started() {
	if pipes.stopR != nil {
		_ = pipes.stopR.Close()
		pipes.stopR = nil
	}
}

// close releases every pipe end the launcher still holds.
func (pipes *childPipes) close() {
	pipes.started()

	if pipes.stopW != nil {
		_ = pipes.stopW.Close()
		pipes.stopW = nil
	}
}

// requestStop closes the stop pipe; the child sees end of file and shuts down.
func (pipes *childPipes) requestStop(*os.Process) error {
	pipes.close()

	return nil
}

func defaultExec(string, []string, []string) error { return ErrRelaunch }
