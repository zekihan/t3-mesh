package netwatch

import (
	"errors"
	"testing"
	"unsafe"
)

// The hand-written MIB_IPNET_ROW2 must match the 88-byte C layout.
func TestIPNetRowLayout(t *testing.T) {
	var row mibIPNetRow2

	if size := unsafe.Sizeof(row); size != 88 {
		t.Fatalf("size = %d, want 88", size)
	}

	if off := unsafe.Offsetof(row.PhysicalAddress); off != 40 {
		t.Errorf("PhysicalAddress offset = %d, want 40", off)
	}

	if off := unsafe.Offsetof(row.State); off != 76 {
		t.Errorf("State offset = %d, want 76", off)
	}
}

// On a host with a default route the call returns the gateway, and its MAC once
// the neighbor entry is resolved.
func TestDefaultGatewayMAC(t *testing.T) {
	gw, mac, err := DefaultGatewayMAC()
	if errors.Is(err, ErrNoGateway) {
		t.Skip("no default route")
	}

	if errors.Is(err, ErrNoMAC) {
		t.Skipf("gateway %s has no resolved neighbor entry", gw)
	}

	if err != nil {
		t.Fatal(err)
	}

	if !gw.Is4() || len(mac) == 0 {
		t.Fatalf("gateway %s mac %s", gw, mac)
	}

	t.Logf("gateway %s mac %s", gw, mac)
}
