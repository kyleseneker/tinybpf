//go:build !linux

package kerneltest

import (
	"net"
	"syscall"
	"testing"
)

// loopback, interfaces, and on are Linux's: elsewhere, TestBuild is all that runs.

func loopback(*testing.T) *net.Interface { panic("not on Linux") }

func interfaces(*testing.T) (primary, peer *net.Interface) { panic("not on Linux") }

func on(*net.Interface) func(network, address string, conn syscall.RawConn) error {
	panic("not on Linux")
}
