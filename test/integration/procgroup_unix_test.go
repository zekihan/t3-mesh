//go:build !windows

package integration

import (
	"os/exec"
	"syscall"
	"time"
)

// inGroup starts cmd in its own process group and cancels it by signaling the group.
func inGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
}

// stopGroup ends the process group of pid, which includes any child a launcher
// script started.
func stopGroup(pid int, exited <-chan struct{}) {
	_ = syscall.Kill(-pid, syscall.SIGTERM)

	select {
	case <-exited:
	case <-time.After(t3StopTimeout):
		_ = syscall.Kill(-pid, syscall.SIGKILL)

		<-exited
	}
}
