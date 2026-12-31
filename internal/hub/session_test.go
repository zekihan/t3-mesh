package hub

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/zekihan/t3-mesh/internal/hub/hubconfig"
	"github.com/zekihan/t3-mesh/internal/proto"
	"github.com/zekihan/t3-mesh/internal/tunnel"
)

func TestRegisterOrdersSessionsByAcceptance(t *testing.T) {
	now := time.Unix(100, 0)
	server := &Server{machines: map[string]*machineState{}, now: func() time.Time { return now }}

	latest := &session{
		machine: "test", accepted: now, id: 2,
		hello: proto.Hello{Version: "v2.0.0", Services: []string{"t3"}, DirectPort: 1234},
	}
	server.register(latest)

	// Earlier accepts may reach register later, including within one clock tick.
	server.register(&session{machine: "test", accepted: now, id: 1})

	if server.liveSession("test") != latest {
		t.Error("a delayed registration won the tie over the later accept")
	}

	for i := 2; i < maxSessionsPerMachine; i++ {
		accepted := now.Add(-time.Duration(i) * time.Second)
		server.register(&session{machine: "test", accepted: accepted})
	}

	oldest := &session{machine: "test", accepted: now.Add(-time.Minute)}

	evicted, registered := server.register(oldest)
	if registered || len(evicted) != 0 {
		t.Error("delayed registration displaced an existing newer session")
	}

	if slices.Contains(server.allSessions(), oldest) {
		t.Error("already displaced registration was published as a hub session")
	}

	if server.liveSession("test") != latest {
		t.Error("a delayed registration replaced the newest session")
	}

	state := server.machines["test"]
	if state.lastReport.version != latest.hello.Version ||
		state.lastPort != latest.hello.DirectPort {
		t.Errorf(
			"unexpected announcement: version %q, port %d",
			state.lastReport.version,
			state.lastPort,
		)
	}

	first := state.sessions[0]
	replacement := &session{machine: "test", accepted: now.Add(time.Second)}

	evicted, registered = server.register(replacement)
	if !registered || len(evicted) != 1 || evicted[0] != first ||
		server.liveSession("test") != replacement {
		t.Error("a later registration did not displace the oldest live session")
	}
}

func TestSessionStatusFollowsNewestLiveSession(t *testing.T) {
	now := time.Unix(100, 0)
	server := &Server{machines: map[string]*machineState{}, now: func() time.Time { return now }}
	snap := &hubconfig.Snapshot{
		Machines: map[string]hubconfig.Machine{
			"test": {Services: map[string]hubconfig.Service{"t3": {}}},
		},
		Release: proto.Release{Version: "v2.0.0"},
	}
	status := func() machineStatus {
		server.mu.Lock()
		defer server.mu.Unlock()

		return server.machineStatusLocked(snap, "test", snap.Machines["test"], now)
	}

	old := &session{
		machine:  "test",
		accepted: now.Add(-time.Second),
		hello:    proto.Hello{Version: "v1.0.0"},
	}
	server.register(old)
	server.recordStatus(old, &proto.Status{RulesRevision: "first", DirectSessions: 2})

	current := &session{
		machine: "test", accepted: now,
		hello: proto.Hello{Version: "v2.0.0", Services: []string{"t3"}},
	}
	server.register(current)

	if got := status(); got.DirectSessions != 0 || got.Acked.Rules != "" {
		t.Errorf(
			"new session inherited %d direct sessions and ack %q",
			got.DirectSessions,
			got.Acked.Rules,
		)
	}

	server.recordStatus(current, &proto.Status{
		RulesRevision: "current", DeviceSessions: 1,
		Services: []proto.ServiceHealth{{
			Name: "t3", State: proto.ServiceReachable, Since: now.UTC().Format(time.RFC3339),
		}},
	})
	server.recordStatus(old, &proto.Status{
		Version: "v1.0.1", RulesRevision: "late", DirectSessions: 3,
		FailedUpdates: []proto.FailedUpdate{{Version: "v2.0.0", Reason: "rolled back"}},
	})

	got := status()
	checkCurrentReport(t, &got)

	current.closing.Store(true)

	got = status()
	if got.Version != "v1.0.1" || got.Acked.Rules != "late" || got.DirectSessions != 3 ||
		!got.Alerts["update-failed"] || !slices.Equal(got.Services.Announced, old.hello.Services) {
		t.Errorf("fallback session did not recover its own status: %+v", got)
	}

	server.unregister(current)
	server.unregister(old)
	server.recordStatus(current, &proto.Status{Version: "v2.0.0", RulesRevision: "stale"})

	if got := status(); got.Connected || got.Version != "v1.0.1" || got.Acked.Rules != "late" {
		t.Errorf("offline status lost the last live report: %+v", got)
	}
}

func checkCurrentReport(t *testing.T, got *machineStatus) {
	t.Helper()

	if got.Version != "v2.0.0" || got.Acked.Rules != "current" || got.DirectSessions != 0 ||
		got.DeviceSessions != 1 || got.Alerts["update-failed"] || len(got.FailedUpdates) != 0 ||
		got.ServiceHealth["t3"].State != proto.ServiceReachable {
		t.Errorf("late report replaced the current session status: %+v", got)
	}
}

type rejectionPipe struct {
	net.Conn

	draining chan struct{}
}

func (*rejectionPipe) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func (conn *rejectionPipe) SetReadDeadline(deadline time.Time) error {
	err := conn.Conn.SetReadDeadline(deadline)
	if err == nil && !deadline.IsZero() {
		close(conn.draining)
	}

	return err //nolint:wrapcheck // transparent net.Conn wrapper
}

type helloWriteGate struct {
	net.Conn

	resume <-chan struct{}
	frame  []byte
}

func (gate *helloWriteGate) Write(buf []byte) (int, error) {
	n, err := gate.Conn.Write(buf)
	if err == nil && bytes.Equal(buf, gate.frame) {
		<-gate.resume
	}

	return n, err //nolint:wrapcheck // transparent net.Conn wrapper
}

func openGatedHello(
	t *testing.T,
	conn net.Conn,
	hello *proto.Hello,
) (*yamux.Session, *tunnel.Control, chan<- struct{}) {
	t.Helper()

	var frame bytes.Buffer

	err := proto.WriteMessage(&frame, hello)
	if err != nil {
		t.Fatal(err)
	}

	resume := make(chan struct{}, 1)

	t.Cleanup(func() { close(resume) })

	gate := &helloWriteGate{Conn: conn, resume: resume, frame: frame.Bytes()}

	ymx, err := yamux.Client(gate, tunnel.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}

	stream, err := ymx.OpenStream()
	if err != nil {
		t.Fatal(err)
	}

	return ymx, tunnel.NewControl(stream), resume
}

func TestLeafRejectionDuringHelloWrite(t *testing.T) {
	harness := newEnv(t)
	cert := harness.newCert("agent-devbox", farFuture)
	harness.fake.SetNewest("agent-devbox", strings.Repeat("b", 64))

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	peer := &rejectionPipe{Conn: server, draining: make(chan struct{})}

	finished := make(chan struct{})
	go func() {
		defer close(finished)

		harness.srv.handleConn(ctx, peer)
	}()

	tc := tls.Client(client, &tls.Config{
		RootCAs:      harness.pool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{proto.TunnelALPN(proto.ProtocolVersion)},
		MinVersion:   tls.VersionTLS13,
	})

	err := tc.HandshakeContext(ctx)
	if err != nil {
		t.Fatal(err)
	}

	hello := proto.Hello{Version: "v0.3.0"}
	ymx, ctrl, resume := openGatedHello(t, tc, &hello)

	sendErr := make(chan error, 1)
	go func() { sendErr <- ctrl.Send(hello) }()

	// Keep Hello's write in flight until the hub has sent its rejection and
	// either started draining the connection or shut down the session.
	select {
	case <-peer.draining:
		resume <- struct{}{}
	case <-ymx.CloseChan():
		t.Fatal("yamux shut down with Hello still in flight")
	case <-ctx.Done():
		t.Fatal("hub did not handle Hello")
	}

	select {
	case err := <-sendErr:
		if err != nil {
			t.Fatalf("send Hello: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("Hello write did not complete")
	}

	select {
	case msg := <-ctrl.Messages():
		if asReject(t, msg).Reason != proto.RejectLeafNotNewest {
			t.Fatalf("got %#v, want leaf-not-newest Reject", msg)
		}
	case <-ctx.Done():
		t.Fatal("hub did not send Reject")
	}

	_ = client.Close()

	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("hub still serving after the client disconnected")
	}
}
