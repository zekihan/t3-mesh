package integration

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// inGroup starts cmd in a new process group and cancels it by ending its
// process tree, which holds anything the t3.cmd wrapper started.
func inGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	cmd.Cancel = func() error { return killTree(cmd.Process.Pid) }
}

func killTree(pid int) error {
	ctx, cancel := context.WithTimeout(context.Background(), t3StopTimeout)
	defer cancel()

	//nolint:gosec // pid is our own child
	err := exec.CommandContext(ctx, "taskkill", "/T", "/F", "/PID", strconv.Itoa(pid)).Run()
	if err != nil {
		return fmt.Errorf("taskkill %d: %w", pid, err)
	}

	return nil
}

// stopGroup ends the process tree of pid. Windows has no graceful signal for a
// console-less tree, so this kills it.
func stopGroup(pid int, exited <-chan struct{}) {
	_ = killTree(pid)

	select {
	case <-exited:
	case <-time.After(t3StopTimeout):
	}
}
