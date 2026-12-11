//go:build !windows

package main

import (
	"context"
	"io"

	"github.com/zekihan/t3-mesh/internal/agent/agentconfig"
)

// runSupervisor runs the launcher in the foreground; systemd and launchd
// capture its output.
func runSupervisor(
	ctx context.Context,
	_ *agentconfig.Config,
	run func(context.Context, io.Writer) error,
) error {
	return run(ctx, nil)
}
