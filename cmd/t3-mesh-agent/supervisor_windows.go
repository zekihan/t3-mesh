package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/svc"

	"github.com/zekihan/t3-mesh/internal/agent/agentconfig"
	"github.com/zekihan/t3-mesh/internal/launcher"
	"github.com/zekihan/t3-mesh/internal/logfile"
)

const (
	serviceName = "t3-mesh-agent"
	// The launcher and agent log, rotated once at this size into agent.log.1.
	logMaxSize = 10 << 20
	// How long the service manager waits for a stop: the launcher gives the
	// agent 10 s before killing it.
	stopWaitHint = 30_000
)

// Service-specific exit codes. Any non-zero exit makes the service manager run
// the recovery actions the installer configures, which restart the service.
const (
	exitRelaunch = 1 // promoted: start again from the new known-good
	exitFailed   = 2 // the launcher stopped with an error
)

// runSupervisor runs the launcher as a Windows service when the service manager
// started this process, and in the foreground otherwise.
func runSupervisor(
	ctx context.Context,
	cfg *agentconfig.Config,
	run func(context.Context, io.Writer) error,
) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect service: %w", err)
	}

	if !isService {
		err = run(ctx, nil)
		if errors.Is(err, launcher.ErrRelaunch) {
			fmt.Fprintln(os.Stderr, "t3-mesh-agent: promoted a new known-good version; "+
				"start the launcher again to run it")

			return nil
		}

		return err
	}

	out, err := logfile.Open(
		filepath.Join(filepath.Dir(cfg.StateDir), "logs", "agent.log"),
		logMaxSize,
	)
	if err != nil {
		return err //nolint:wrapcheck // logfile errors carry their context
	}
	defer out.Close()

	err = svc.Run(serviceName, &service{ctx: ctx, run: run, out: out})
	if err != nil {
		return fmt.Errorf("run service: %w", err)
	}

	return nil
}

type service struct {
	ctx context.Context //nolint:containedctx // svc.Handler takes no context
	run func(context.Context, io.Writer) error
	out io.Writer
}

// Execute runs the launcher until the service manager asks it to stop or the
// launcher ends by itself, after a promotion or an error.
func (handler *service) Execute(
	_ []string,
	requests <-chan svc.ChangeRequest,
	status chan<- svc.Status,
) (bool, uint32) {
	log := newLoggerTo(handler.out, slog.LevelInfo)

	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(handler.ctx)
	defer cancel()

	done := make(chan error, 1)

	go func() { done <- handler.run(ctx, handler.out) }()

	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case req := <-requests:
			switch req.Cmd { //nolint:exhaustive // only these are accepted
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: stopWaitHint}

				cancel()

				err := <-done
				if err != nil && !errors.Is(err, launcher.ErrRelaunch) {
					log.Error("Launcher stopped with an error", slog.Any("err", err))

					return true, exitFailed
				}

				return false, 0
			}
		case err := <-done:
			if errors.Is(err, launcher.ErrRelaunch) {
				log.Info("Exiting so the service restarts from the new known-good")

				return true, exitRelaunch
			}

			log.Error("Launcher stopped", slog.Any("err", err))

			return true, exitFailed
		}
	}
}
