package agent

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/zekihan/t3-mesh/internal/proto"
)

func (agent *Agent) statusLoop(ctx context.Context) {
	ticker := time.NewTicker(agent.statusEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-agent.statusNudge:
		}

		agent.sendStatus()
	}
}

func (agent *Agent) sendStatus() {
	s := agent.current()
	if s == nil {
		return
	}

	err := s.ctrl.Send(agent.buildStatus())
	if err != nil {
		agent.log.Debug("Status send failed", slog.Any("err", err))
	}
}

func (agent *Agent) buildStatus() proto.Status {
	agent.mu.Lock()
	cachedRelease := agent.cache.Release
	st := proto.Status{
		Version:             agent.version,
		Warnings:            append(slices.Clone(agent.warnings), agent.exposureWarnings...),
		Services:            slices.Clone(agent.services),
		ReleaseRevision:     cachedRelease.Revision,
		RulesRevision:       agent.cache.Rules.Revision,
		RevocationRevision:  agent.cache.Revocations.Revision,
		TrustBundleRevision: agent.cache.TrustBundle.Revision,

		DeviceLeavesRevision: agent.cache.DeviceLeaves.Revision,
	}

	if agent.ident.Leaf != nil {
		st.CertNotAfter = agent.ident.Leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	agent.mu.Unlock()

	if agent.direct != nil {
		st.DirectSessions = agent.direct.Sessions()
		st.DeviceSessions = agent.direct.DeviceSessions()

		if port, addrs := agent.direct.DeviceListener(); port != 0 {
			st.DeviceListener = &proto.DeviceListener{Port: port, Addrs: addrs}
		}
	}

	if agent.upd != nil {
		st.FailedUpdates = agent.upd.FailedUpdates()

		if cachedRelease.Version != st.Version {
			st.ReleaseRevision = agent.upd.LastAppliedRelease()
		}
	}

	return st
}
