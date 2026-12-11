package netwatch

import (
	"fmt"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// mibIPNetRow2 is MIB_IPNET_ROW2 from netioapi.h, which golang.org/x/sys does not
// define: a neighbor (ARP or NDP) table entry.
type mibIPNetRow2 struct {
	Address               windows.RawSockaddrInet
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte
	PhysicalAddressLength uint32
	State                 uint32
	Flags                 uint8
	_                     [3]byte
	ReachabilityTime      uint32
}

// NL_NEIGHBOR_STATE values below which an entry holds no usable address.
const nlnsProbe = 2

var procGetIPNetEntry2 = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpNetEntry2")

// DefaultGatewayMAC returns the IPv4 default gateway with the lowest route
// metric and its MAC address from the neighbor table. It returns ErrNoGateway
// when there is no default route and ErrNoMAC (with the gateway address) when the
// neighbor entry is missing or unresolved.
func DefaultGatewayMAC() (netip.Addr, net.HardwareAddr, error) {
	route, ok, err := defaultRoute()
	if err != nil {
		return netip.Addr{}, nil, err
	}

	if !ok {
		return netip.Addr{}, nil, ErrNoGateway
	}

	gateway := sockaddrAddr(&route.NextHop)

	row := mibIPNetRow2{
		Address:        route.NextHop,
		InterfaceIndex: route.InterfaceIndex,
		InterfaceLuid:  route.InterfaceLuid,
	}

	//nolint:errcheck // the status is the return value; the third result is GetLastError
	ret, _, _ := procGetIPNetEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if ret != 0 {
		return gateway, nil, ErrNoMAC
	}

	n := row.PhysicalAddressLength
	if n == 0 || n > uint32(len(row.PhysicalAddress)) || row.State < nlnsProbe {
		return gateway, nil, ErrNoMAC
	}

	return gateway, net.HardwareAddr(append([]byte(nil), row.PhysicalAddress[:n]...)), nil
}

// defaultRoute returns the IPv4 route to 0.0.0.0/0 through a gateway with the
// lowest metric.
func defaultRoute() (windows.MibIpForwardRow2, bool, error) {
	var table *windows.MibIpForwardTable2

	err := windows.GetIpForwardTable2(windows.AF_INET, &table)
	if err != nil {
		return windows.MibIpForwardRow2{}, false, fmt.Errorf("read route table: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	var (
		best  windows.MibIpForwardRow2
		found bool
	)

	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 || row.Loopback != 0 {
			continue
		}

		hop := sockaddrAddr(&row.NextHop)
		if !hop.Is4() || hop.IsUnspecified() {
			continue
		}

		if !found || row.Metric < best.Metric {
			best, found = row, true
		}
	}

	return best, found, nil
}

// sockaddrAddr returns the IPv4 address in a SOCKADDR_INET, or the zero Addr.
func sockaddrAddr(sa *windows.RawSockaddrInet) netip.Addr {
	if sa.Family != windows.AF_INET {
		return netip.Addr{}
	}

	v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa))

	return netip.AddrFrom4(v4.Addr)
}
