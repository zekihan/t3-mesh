package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// privilegedName names the account doctor checks need for files it cannot read.
const privilegedName = "an elevated Administrator"

func defaultConfigPath() string {
	dir := os.Getenv("ProgramData")
	if dir == "" {
		dir = `C:\ProgramData`
	}

	return filepath.Join(dir, "t3-mesh", "agent.yaml")
}

func privileged() bool { return windows.GetCurrentProcessToken().IsElevated() }

// executable is always true: Windows has no execute bit, and staging names the
// binary .exe.
func executable(os.FileInfo) bool { return true }
