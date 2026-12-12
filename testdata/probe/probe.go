// The source of tinygo_probe.ll, which the IR and transform tests run on as real TinyGo output. make fixtures
// regenerates it, for linux/amd64 with a pinned TinyGo image, and CI fails if the committed file differs.
//
// A tracepoint program that reads a user-space struct into a buffer TinyGo allocates and sends a record through a ring
// buffer, so the fixture has helper calls, a runtime.alloc, and a map.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	afINET     = 2
	ipProtoTCP = 6
)

var events = bpf.MapDef{
	Type:       bpf.MapTypeRingbuf,
	MaxEntries: 1 << 24,
}

type connectEvent struct {
	PID       uint32
	DstAddrBE uint32
	DstPortBE uint16
	Proto     uint8
	_         uint8
	Comm      [4]byte
}

type tpConnectArgs struct {
	_         [24]byte
	Uservaddr uint64
}

type sockaddrIn struct {
	Family uint16
	PortBE uint16
	AddrBE uint32
	_      [8]byte
}

// handle_connect is the tracepoint entry point. //export keeps TinyGo from
// eliminating it; tinybpf assigns the tracepoint ELF section.
//
//export handle_connect
func handle_connect(ctx unsafe.Pointer) int32 {
	args := (*tpConnectArgs)(ctx)
	if args == nil || args.Uservaddr == 0 {
		return 0
	}

	var sa sockaddrIn
	if bpf.ProbeReadUser(unsafe.Pointer(&sa), uint32(unsafe.Sizeof(sa)), unsafe.Pointer(uintptr(args.Uservaddr))) != 0 {
		return 0
	}
	if sa.Family != afINET {
		return 0
	}

	pid := uint32(bpf.GetCurrentPidTgid() >> 32)
	ev := connectEvent{
		PID:       pid,
		DstAddrBE: sa.AddrBE,
		DstPortBE: sa.PortBE,
		Proto:     ipProtoTCP,
		Comm:      [4]byte{'t', 'c', 'p', '4'},
	}

	_ = bpf.RingbufOutput(unsafe.Pointer(&events), unsafe.Pointer(&ev), uint64(unsafe.Sizeof(ev)), 0)
	return 0
}

func main() {}
