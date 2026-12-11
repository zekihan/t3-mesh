package main

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

// testPort binds a TCP socket to the port and releases it. Unlike on Unix the
// probe sets no SO_REUSEADDR: on Windows that option lets a socket share a port
// that is in use, which would hide the conflict the probe looks for.
func testPort(addr net.IP, port int) error {
	var endpoint windows.Sockaddr

	family := windows.AF_INET6
	if ipv4 := addr.To4(); ipv4 != nil {
		family = windows.AF_INET
		endpoint = &windows.SockaddrInet4{Port: port, Addr: [4]byte(ipv4)}
	} else {
		endpoint = &windows.SockaddrInet6{Port: port, Addr: [16]byte(addr.To16())}
	}

	sock, err := windows.Socket(family, windows.SOCK_STREAM, windows.IPPROTO_TCP)
	if family == windows.AF_INET6 && errors.Is(err, windows.WSAEAFNOSUPPORT) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("inspect TCP port: %w", err)
	}

	defer windows.Closesocket(sock) //nolint:errcheck // a probe socket has nothing to flush

	err = windows.Bind(sock, endpoint)
	if family == windows.AF_INET6 && errors.Is(err, windows.WSAEADDRNOTAVAIL) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("bind TCP probe: %w", err)
	}

	return nil
}
