//go:build !windows

package main

import (
	"os"
	"runtime"
)

// privilegedName names the account doctor checks need for files it cannot read.
const privilegedName = "root"

func defaultConfigPath() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/t3-mesh/agent.yaml"
	}

	return "/etc/t3-mesh/agent.yaml"
}

func privileged() bool { return os.Geteuid() == 0 }

func executable(info os.FileInfo) bool { return info.Mode().Perm()&0o111 != 0 }
