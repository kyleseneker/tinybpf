//go:build !linux

package kerneltest

import (
	"net"
	"syscall"
	"testing"
)

// interfaces and on are Linux's: elsewhere, TestBuild is all that runs.

func interfaces(*testing.T) (primary, peer *net.Interface) { panic("not on Linux") }

func on(*net.Interface) func(network, address string, conn syscall.RawConn) error {
	panic("not on Linux")
}
