package agent

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zekihan/t3-mesh/internal/proto"
)

func TestLocalStatusWithoutHub(t *testing.T) {
	rig := newHarness(t, func(opts *hopts) {
		opts.noHub = true
		opts.noStart = true
	})

	dir, err := socketTempDir()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	path := filepath.Join(dir, "agent.sock")

	rig.agent.statusSocket = path
	rig.start()

	var status *LocalStatus

	waitFor(t, "local status and service probe", func() bool {
		snapshot, err := ReadLocalStatus(t.Context(), path)
		if err != nil || len(snapshot.Report.Services) == 0 {
			return false
		}

		status = snapshot

		return true
	})

	if status.TunnelConnected || status.ConnectedSince != nil || status.DirectActive ||
		status.DirectReason == "" || status.Report.Version != "dev" ||
		status.Report.CertNotAfter == "" || status.Report.Services[0].State != proto.ServiceReachable {
		t.Fatalf("offline status: %+v", status)
	}

	if len(status.Links) != 1 || !status.Links[0].Bound || status.Links[0].Port != rig.linkPort {
		t.Fatalf("links: %+v", status.Links)
	}

	checkSocketAccess(t, path)
	checkReadOnlyProtocol(t, path)
}

func checkReadOnlyProtocol(t *testing.T, path string) {
	t.Helper()

	dialer := net.Dialer{}

	conn, err := dialer.DialContext(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	err = proto.WriteLine(conn, localRequest{Op: "restart"})
	if err != nil {
		t.Fatal(err)
	}

	var reply localReply

	decoder := json.NewDecoder(conn)

	err = decoder.Decode(&reply)
	if err != nil || reply.Error == "" || reply.Status != nil {
		t.Fatalf("invalid operation reply %+v, err %v", reply, err)
	}

	err = decoder.Decode(&reply)
	if err == nil {
		t.Fatal("received a second reply on one connection")
	}
}

func TestLocalStatusStalledClientDoesNotBlock(t *testing.T) {
	var listen net.ListenConfig

	ln, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())

	done := make(chan error, 1)
	go func() { done <- serveLocalStatus(ctx, ln, func() *LocalStatus { return &LocalStatus{} }) }()

	t.Cleanup(func() {
		cancel()

		serveErr := <-done
		if serveErr != nil {
			t.Error(serveErr)
		}
	})

	var dialer net.Dialer

	stalled, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()

	client, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	err = client.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}

	err = proto.WriteLine(client, localRequest{Op: "status"})
	if err != nil {
		t.Fatal(err)
	}

	var reply localReply

	err = json.NewDecoder(client).Decode(&reply)
	if err != nil || reply.Status == nil {
		t.Fatalf("status reply: %+v, error: %v", reply, err)
	}
}
