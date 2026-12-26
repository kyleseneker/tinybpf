//go:build !linux

package kerneltest

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
)

// loopback, interfaces, route, segment, and on are Linux's: elsewhere, TestBuild is all that runs.

func loopback(*testing.T) *net.Interface { panic("not on Linux") }

func interfaces(*testing.T) (primary, peer *net.Interface) { panic("not on Linux") }

func (*loaded) route(uint16) (at string) { panic("not on Linux") }

func (*loaded) segment() (by netip.Addr, at string) { panic("not on Linux") }

func on(*net.Interface) func(network, address string, conn syscall.RawConn) error {
	panic("not on Linux")
}
