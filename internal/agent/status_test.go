package agent

import (
	"log/slog"
	"testing"

	"github.com/zekihan/t3-mesh/internal/agent/state"
	"github.com/zekihan/t3-mesh/internal/agent/updater"
	"github.com/zekihan/t3-mesh/internal/launcher"
	"github.com/zekihan/t3-mesh/internal/proto"
)

func TestStatusOnlyAcknowledgesAppliedRelease(t *testing.T) {
	const running = "v1.0.0"

	updates, err := updater.New(updater.Options{
		Version: running, StateDir: t.TempDir(), Layout: launcher.Layout{Dir: t.TempDir()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer updates.Close()

	current := &session{}
	agt := &Agent{
		cur: current, cache: &state.Cache{}, version: running,
		upd: updates, log: slog.New(slog.DiscardHandler),
	}

	agt.cache.Release = proto.Release{Version: running, Revision: "cached"}
	if got := agt.buildStatus().ReleaseRevision; got != "cached" {
		t.Errorf("matching release before reconnect: ack = %q, want cached", got)
	}

	check := func(release proto.Release, want string) {
		t.Helper()
		agt.handleMessage(current, release)

		if got := agt.buildStatus().ReleaseRevision; got != want {
			t.Errorf(
				"running %s, advertised %s: ack = %q, want %q",
				running,
				release.Version,
				got,
				want,
			)
		}

		if agt.cache.Release != release {
			t.Errorf("cached release = %+v, want %+v", agt.cache.Release, release)
		}
	}

	check(proto.Release{Version: "v2.0.0", Revision: "pending"}, "")
	check(proto.Release{Version: running, Revision: "applied"}, "applied")
	check(proto.Release{Version: "v2.0.0", Revision: "next"}, "applied")
}
