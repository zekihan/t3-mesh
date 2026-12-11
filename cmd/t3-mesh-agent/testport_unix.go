//go:build !windows

package main

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func testPort(addr net.IP, port int) error {
	var endpoint unix.Sockaddr

	family := unix.AF_INET6
	if ipv4 := addr.To4(); ipv4 != nil {
		family = unix.AF_INET
		endpoint = &unix.SockaddrInet4{Port: port, Addr: [4]byte(ipv4)}
	} else {
		endpoint = &unix.SockaddrInet6{Port: port, Addr: [16]byte(addr.To16())}
	}

	fd, err := unix.Socket(family, unix.SOCK_STREAM, unix.IPPROTO_TCP)
	if family == unix.AF_INET6 && errors.Is(err, unix.EAFNOSUPPORT) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("inspect TCP port: %w", err)
	}

	defer unix.Close(fd)

	err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	if err != nil {
		return fmt.Errorf("set TCP probe options: %w", err)
	}

	err = unix.Bind(fd, endpoint)
	if family == unix.AF_INET6 && errors.Is(err, unix.EADDRNOTAVAIL) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("bind TCP probe: %w", err)
	}

	return nil
}
