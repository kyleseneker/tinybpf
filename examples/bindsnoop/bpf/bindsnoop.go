// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2021 Hengqi Chen

// Compiled by TinyGo; see bindsnoop_stub.go for the standard-Go IDE placeholder.
//
// A port of bindsnoop from BCC's libbpf-tools (see LICENSE in this directory):
// a kprobe on inet_bind and inet6_bind keeps each call's socket per thread, and
// the kretprobe reads the bound socket's port, address, protocol, and options
// and emits them with the call's return value.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	maxEntries  = 10240
	maxPorts    = 1024
	taskCommLen = 16
)

// filterCg, targetPid, ignoreErrors, and filterByPort are set by the loader before load, read-only once loaded, as
// C's const volatile options, so the verifier knows their values.
//
// filterCg, when true, traces only the tasks under the cgroup in cgroupMap.
//
//go:section .rodata
var filterCg bool

// targetPid, when not 0, is the only process traced.
//
//go:section .rodata
var targetPid int32

// ignoreErrors, when true, reports only the binds that succeed.
//
//go:section .rodata
var ignoreErrors = true

// filterByPort, when true, reports only the binds to a port in ports.
//
//go:section .rodata
var filterByPort bool

// cgroupMap holds the cgroup that filterCg traces.
var cgroupMap = bpf.Map[uint32, uint32]{Type: bpf.MapTypeCgroupArray, MaxEntries: 1}

// sockets holds each thread's socket from the entry to inet_bind or inet6_bind until it returns.
var sockets = bpf.Map[uint32, *bpfCoreSocket]{Type: bpf.MapTypeHash, MaxEntries: maxEntries}

// ports holds the ports that filterByPort reports.
var ports = bpf.Map[uint16, uint16]{Type: bpf.MapTypeHash, MaxEntries: maxPorts}

var events = bpf.MapDef{
	Type:      bpf.MapTypePerfEventArray,
	KeySize:   4,
	ValueSize: 4,
}

// bindEvent mirrors struct bind_event in bindsnoop.h.
type bindEvent struct {
	Addr       [16]byte
	TsUs       uint64
	Pid        uint32
	BoundDevIf uint32
	Ret        int32
	Port       uint16
	Proto      uint16
	Opts       uint8 // union bind_options: one bit each for the options inetSockOpts and sockOpts report
	Ver        uint8
	Task       [taskCommLen]byte
}

// The bits of bindEvent.Opts, as union bind_options lays them out.
const (
	optFreebind = 1 << iota
	optTransparent
	optBindAddressNoPort
	optReuseAddress
	optReusePort
)

// bpfCoreSocket names the struct socket field this program reads.
type bpfCoreSocket struct {
	Sk *bpfCoreSock
}

// bpfCoreIn6Addr is struct in6_addr, whose bytes the program copies whole.
type bpfCoreIn6Addr struct {
	In6U [16]byte
}

// bpfCoreSockCommon names the struct sock_common fields this program reads; skc_reuse and skc_reuseport are bit
// fields.
type bpfCoreSockCommon struct {
	SkcReuse      uint8
	SkcReuseport  uint8
	SkcBoundDevIf int32
	SkcV6RcvSaddr bpfCoreIn6Addr
}

// bpfCoreSock names the struct sock fields this program reads; sk_protocol is a bit field before Linux 5.6.
type bpfCoreSock struct {
	__skCommon bpfCoreSockCommon //nolint:revive // kernel field name
	SkProtocol uint16
}

// bpfCoreInetSock names the struct inet_sock fields this program reads, which every kernel has.
type bpfCoreInetSock struct {
	InetSaddr uint32
	InetSport uint16
}

// bpfCoreInetSock___o is inet_sock before Linux 6.6, whose options are bit fields.
type bpfCoreInetSock___o struct { //nolint:revive // CO-RE flavor name
	Freebind          uint8
	Transparent       uint8
	BindAddressNoPort uint8
}

// bpfCoreInetSock___x is inet_sock since Linux 6.6, which holds its options in inet_flags.
type bpfCoreInetSock___x struct { //nolint:revive // CO-RE flavor name
	InetFlags uint64
}

// The bits of inet_flags since Linux 6.6, as enum inet_flags numbers them.
const (
	inetFlagsFreebind          = 11
	inetFlagsTransparent       = 15
	inetFlagsBindAddressNoPort = 18
)

// traced reports whether the current task is one filterCg traces.
func traced() bool {
	return !filterCg || bpf.CurrentTaskUnderCgroup(unsafe.Pointer(&cgroupMap), 0) != 0
}

// probeEntry keeps the socket a bind of targetPid's, or of any process's, is given, until the bind returns.
func probeEntry(socket *bpfCoreSocket) int32 {
	pidTgid := bpf.GetCurrentPidTgid()
	pid := uint32(pidTgid >> 32)
	tid := uint32(pidTgid)
	if targetPid != 0 && uint32(targetPid) != pid {
		return 0
	}
	sockets.Update(&tid, &socket, bpf.Any)
	return 0
}

// probeExit reports the bind of version ver, 4 or 6, that the current thread returns from, with its result.
func probeExit(ctx unsafe.Pointer, ver uint8) int32 {
	pidTgid := bpf.GetCurrentPidTgid()
	pid := uint32(pidTgid >> 32)
	tid := uint32(pidTgid)
	socketp := sockets.Lookup(&tid)
	if socketp == nil {
		return 0
	}
	ret := int32((*bpf.PtRegs)(ctx).Ret())
	if !ignoreErrors || ret == 0 {
		report(ctx, *socketp, pid, ret, ver)
	}
	sockets.Delete(&tid)
	return 0
}

// report emits the bind to socket that process pid returned ret from, unless filterByPort leaves out its port.
func report(ctx unsafe.Pointer, socket *bpfCoreSocket, pid uint32, ret int32, ver uint8) {
	var sock *bpfCoreSock
	bpf.ProbeReadKernel(unsafe.Pointer(&sock), 8, unsafe.Pointer(&socket.Sk))
	inet := (*bpfCoreInetSock)(unsafe.Pointer(sock))

	var sport uint16
	bpf.ProbeReadKernel(unsafe.Pointer(&sport), 2, unsafe.Pointer(&inet.InetSport))
	sport = bpf.Ntohs(sport)
	if filterByPort && ports.Lookup(&sport) == nil {
		return
	}

	var ev bindEvent
	ev.Opts = inetSockOpts(unsafe.Pointer(sock)) | sockOpts(sock)
	ev.TsUs = bpf.KtimeGetNs() / 1000
	ev.Pid = pid
	ev.Port = sport
	bpf.ProbeReadKernel(unsafe.Pointer(&ev.BoundDevIf), 4, unsafe.Pointer(&sock.__skCommon.SkcBoundDevIf))
	ev.Ret = ret
	ev.Proto = uint16(bpf.CoreReadBitfield(unsafe.Pointer(&sock.SkProtocol)))
	bpf.GetCurrentComm(unsafe.Pointer(&ev.Task), taskCommLen)
	ev.Ver = ver
	if ver == 4 {
		bpf.ProbeReadKernel(unsafe.Pointer(&ev.Addr), 4, unsafe.Pointer(&inet.InetSaddr))
	} else {
		bpf.ProbeReadKernel(unsafe.Pointer(&ev.Addr), 16, unsafe.Pointer(&sock.__skCommon.SkcV6RcvSaddr))
	}
	bpf.PerfEventOutput(ctx, unsafe.Pointer(&events), bpf.FCurrentCPU, unsafe.Pointer(&ev), uint64(unsafe.Sizeof(ev)))
}

// inetSockOpts returns the options inet_sock holds, as bindEvent.Opts bits: from its bit fields before Linux 6.6, and
// from inet_flags since.
func inetSockOpts(sk unsafe.Pointer) uint8 {
	o := (*bpfCoreInetSock___o)(sk)
	x := (*bpfCoreInetSock___x)(sk)
	var flags uint64
	if bpf.CoreFieldExists(unsafe.Pointer(&x.InetFlags)) != 0 {
		bpf.ProbeReadKernel(unsafe.Pointer(&flags), 8, unsafe.Pointer(&x.InetFlags))
	}
	var opts uint8
	if bpf.CoreFieldExists(unsafe.Pointer(&o.Freebind)) != 0 {
		opts |= uint8(bpf.CoreReadBitfield(unsafe.Pointer(&o.Freebind))) * optFreebind
	} else {
		opts |= uint8(flags>>inetFlagsFreebind&1) * optFreebind
	}
	if bpf.CoreFieldExists(unsafe.Pointer(&o.Transparent)) != 0 {
		opts |= uint8(bpf.CoreReadBitfield(unsafe.Pointer(&o.Transparent))) * optTransparent
	} else {
		opts |= uint8(flags>>inetFlagsTransparent&1) * optTransparent
	}
	if bpf.CoreFieldExists(unsafe.Pointer(&o.BindAddressNoPort)) != 0 {
		opts |= uint8(bpf.CoreReadBitfield(unsafe.Pointer(&o.BindAddressNoPort))) * optBindAddressNoPort
	} else {
		opts |= uint8(flags>>inetFlagsBindAddressNoPort&1) * optBindAddressNoPort
	}
	return opts
}

// sockOpts returns the options sock_common holds, as bindEvent.Opts bits: the lowest bit of each bit field, as C's
// assignment to a one-bit field keeps.
func sockOpts(sock *bpfCoreSock) uint8 {
	reuse := bpf.CoreReadBitfield(unsafe.Pointer(&sock.__skCommon.SkcReuse)) & 1
	reusePort := bpf.CoreReadBitfield(unsafe.Pointer(&sock.__skCommon.SkcReuseport)) & 1
	return uint8(reuse)*optReuseAddress | uint8(reusePort)*optReusePort
}

// ipv4_bind_entry keeps the socket of each inet_bind.
//
//export ipv4_bind_entry
func ipv4_bind_entry(ctx unsafe.Pointer) int32 { //nolint:revive // C program name
	if !traced() {
		return 0
	}
	return probeEntry((*bpfCoreSocket)(unsafe.Pointer(uintptr((*bpf.PtRegs)(ctx).Parm1()))))
}

// ipv4_bind_exit reports each inet_bind.
//
//export ipv4_bind_exit
func ipv4_bind_exit(ctx unsafe.Pointer) int32 { //nolint:revive // C program name
	if !traced() {
		return 0
	}
	return probeExit(ctx, 4)
}

// ipv6_bind_entry keeps the socket of each inet6_bind.
//
//export ipv6_bind_entry
func ipv6_bind_entry(ctx unsafe.Pointer) int32 { //nolint:revive // C program name
	if !traced() {
		return 0
	}
	return probeEntry((*bpfCoreSocket)(unsafe.Pointer(uintptr((*bpf.PtRegs)(ctx).Parm1()))))
}

// ipv6_bind_exit reports each inet6_bind.
//
//export ipv6_bind_exit
func ipv6_bind_exit(ctx unsafe.Pointer) int32 { //nolint:revive // C program name
	if !traced() {
		return 0
	}
	return probeExit(ctx, 6)
}

func main() {}
