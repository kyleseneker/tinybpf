// The programs that a network hook runs, as the test makes it do.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
	"github.com/kyleseneker/tinybpf/testdata/kernel/shared"
)

// from is the address that a hook's program changes, and to what it changes it to.
var from, to shared.Address

// bpfCoreBpfSockAddrKern is struct bpf_sock_addr_kern, the kernel's own context of a socket address hook.
type bpfCoreBpfSockAddrKern struct {
	Uaddr    unsafe.Pointer
	Uaddrlen int32
}

// rewrite4 changes the IPv4 address in ctx if it is from, and reports whether it was.
func rewrite4(ctx *bpf.BpfSockAddr) bool {
	if ctx.UserIP4 != from.IP[0] || ctx.UserPort != from.Port {
		return false
	}
	ctx.UserIP4 = to.IP[0]
	ctx.UserPort = to.Port
	return true
}

// rewrite6 is rewrite4 for an IPv6 address.
func rewrite6(ctx *bpf.BpfSockAddr) bool {
	if ctx.UserIP6 != from.IP || ctx.UserPort != from.Port {
		return false
	}
	ctx.UserIP6 = to.IP
	ctx.UserPort = to.Port
	return true
}

func bpfKfuncBpfCastToKernCtx(ctx unsafe.Pointer) unsafe.Pointer

func bpfKfuncBpfSockAddrSetSunPath(ctx *bpfCoreBpfSockAddrKern, path *byte, size uint32) int32

// rewriteUnix is rewrite4 for a Unix socket's address, whose path only the kernel's context holds.
func rewriteUnix(ctx *bpf.BpfSockAddr) bool {
	const family = 2 // the bytes before the path
	kern := (*bpfCoreBpfSockAddrKern)(bpfKfuncBpfCastToKernCtx(unsafe.Pointer(ctx)))
	var path [len(from.Path)]byte
	if kern.Uaddrlen != family+int32(len(path)) {
		return false
	}
	bpf.ProbeReadKernel(unsafe.Pointer(&path), uint32(len(path)), unsafe.Add(kern.Uaddr, family))
	return path == from.Path && bpfKfuncBpfSockAddrSetSunPath(kern, &to.Path[0], uint32(len(path))) == 0
}

// allow is what a hook that can refuse an address returns: 0, which refuses it, for one that a program changed if k is
// set.
func allow(changed bool) int32 {
	if changed && k != 0 {
		return 0
	}
	return 1
}

//export bind4
func bind4(ctx *bpf.BpfSockAddr) int32 { return allow(rewrite4(ctx)) }

//export bind6
func bind6(ctx *bpf.BpfSockAddr) int32 { return allow(rewrite6(ctx)) }

//export connect4
func connect4(ctx *bpf.BpfSockAddr) int32 { return allow(rewrite4(ctx)) }

//export connect6
func connect6(ctx *bpf.BpfSockAddr) int32 { return allow(rewrite6(ctx)) }

//export connect_unix
func connect_unix(ctx *bpf.BpfSockAddr) int32 { return allow(rewriteUnix(ctx)) }

//export sendmsg4
func sendmsg4(ctx *bpf.BpfSockAddr) int32 { return allow(rewrite4(ctx)) }

//export sendmsg6
func sendmsg6(ctx *bpf.BpfSockAddr) int32 { return allow(rewrite6(ctx)) }

//export sendmsg_unix
func sendmsg_unix(ctx *bpf.BpfSockAddr) int32 { return allow(rewriteUnix(ctx)) }

// report returns 1, all that a hook that reports an address may.
func report(bool) int32 { return 1 }

//export recvmsg4
func recvmsg4(ctx *bpf.BpfSockAddr) int32 { return report(rewrite4(ctx)) }

//export recvmsg6
func recvmsg6(ctx *bpf.BpfSockAddr) int32 { return report(rewrite6(ctx)) }

//export recvmsg_unix
func recvmsg_unix(ctx *bpf.BpfSockAddr) int32 { return report(rewriteUnix(ctx)) }

//export getpeername4
func getpeername4(ctx *bpf.BpfSockAddr) int32 { return report(rewrite4(ctx)) }

//export getpeername6
func getpeername6(ctx *bpf.BpfSockAddr) int32 { return report(rewrite6(ctx)) }

//export getpeername_unix
func getpeername_unix(ctx *bpf.BpfSockAddr) int32 { return report(rewriteUnix(ctx)) }

//export getsockname4
func getsockname4(ctx *bpf.BpfSockAddr) int32 { return report(rewrite4(ctx)) }

//export getsockname6
func getsockname6(ctx *bpf.BpfSockAddr) int32 { return report(rewrite6(ctx)) }

//export getsockname_unix
func getsockname_unix(ctx *bpf.BpfSockAddr) int32 { return report(rewriteUnix(ctx)) }

// sock_ops_states leaves in result the states that an end of a connection to port n goes through, 4 bits for each: the
// client's, or, if k is set, the server's.
//
//export sock_ops_states
func sock_ops_states(ctx *bpf.BpfSockOps) int32 {
	port, start := bpf.Ntohl(ctx.RemotePort), uint32(bpf.SockOpsTCPConnectCb)
	if k != 0 {
		port, start = ctx.LocalPort, bpf.SockOpsPassiveEstablishedCb
	}
	if port != n {
		return 1
	}
	switch ctx.Op {
	case start:
		bpf.SockOpsCbFlagsSet(unsafe.Pointer(ctx), bpf.SockOpsStateCbFlag)
	case bpf.SockOpsStateCb:
		result = result<<4 | ctx.Args[1]
	}
	return 1
}

// sock_ops_settings has both ends of a connection to port n use ECN, and sets the client's TCP_USER_TIMEOUT to k. It
// leaves in result whether the client uses ECN once connected.
//
//export sock_ops_settings
func sock_ops_settings(ctx *bpf.BpfSockOps) int32 {
	const (
		solTCP         = 6
		tcpUserTimeout = 18
		tcpECNOK       = 1
	)
	isClient := bpf.Ntohl(ctx.RemotePort) == n
	if !isClient && ctx.LocalPort != n {
		return 1
	}
	switch {
	case ctx.Op == bpf.SockOpsNeedsEcn:
		*ctx.Reply() = 1
	case ctx.Op == bpf.SockOpsActiveEstablishedCb && isClient:
		timeout := k
		bpf.Setsockopt(unsafe.Pointer(ctx), solTCP, tcpUserTimeout, unsafe.Pointer(&timeout), 4)
		result = ctx.EcnFlags & tcpECNOK
	}
	return 1
}

// option is a TCP option, of a kind that is for experiments.
type option struct {
	Kind, Len uint8
	Magic     uint16
	Value     uint32
}

// sock_ops_header has a client of port n send k in a TCP option, which the server leaves in result.
//
//export sock_ops_header
func sock_ops_header(ctx *bpf.BpfSockOps) int32 {
	o := option{Kind: 254, Len: 8, Magic: 0xeb9f}
	if ctx.LocalPort == n && ctx.Op == bpf.SockOpsPassiveEstablishedCb {
		o.Len = 4 // with the magic number, what it looks for
		header := ctx.SkbData
		if uintptr(header)+20 > uintptr(ctx.SkbDataEnd) || *(*uint16)(unsafe.Add(header, 2)) != bpf.Htons(uint16(n)) {
			return 1
		}
		if bpf.LoadHdrOpt(unsafe.Pointer(ctx), unsafe.Pointer(&o), uint32(unsafe.Sizeof(o)), 0) == int64(unsafe.Sizeof(o)) {
			result = o.Value
		}
	}
	if bpf.Ntohl(ctx.RemotePort) != n {
		return 1
	}
	switch ctx.Op {
	case bpf.SockOpsTCPConnectCb:
		bpf.SockOpsCbFlagsSet(unsafe.Pointer(ctx), bpf.SockOpsWriteHdrOptCbFlag)
	case bpf.SockOpsHdrOptLenCb:
		bpf.ReserveHdrOpt(unsafe.Pointer(ctx), uint32(unsafe.Sizeof(o)), 0)
	case bpf.SockOpsWriteHdrOptCb:
		o.Value = k
		bpf.StoreHdrOpt(unsafe.Pointer(ctx), unsafe.Pointer(&o), uint32(unsafe.Sizeof(o)), 0)
	}
	return 1
}
