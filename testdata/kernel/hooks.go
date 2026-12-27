// The programs that a network hook runs, as the test makes it do.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
	"github.com/kyleseneker/tinybpf/testdata/kernel/shared"
)

// from is the address that a hook's program changes, or chooses a socket for, and to what it changes it to, or refuses.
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

// newState returns the state that an end of a connection to port n goes to, or 0 if ctx is for something else: the
// client's, or, if k is set, the server's.
func newState(ctx *bpf.BpfSockOps) uint32 {
	port, start := bpf.Ntohl(ctx.RemotePort), uint32(bpf.SockOpsTCPConnectCb)
	if k != 0 {
		port, start = ctx.LocalPort, bpf.SockOpsPassiveEstablishedCb
	}
	if port != n {
		return 0
	}
	switch ctx.Op {
	case start:
		bpf.SockOpsCbFlagsSet(unsafe.Pointer(ctx), bpf.SockOpsStateCbFlag)
	case bpf.SockOpsStateCb:
		return ctx.Args[1]
	}
	return 0
}

// sock_ops_states leaves in result the states that newState gives, 4 bits for each.
//
//export sock_ops_states
func sock_ops_states(ctx *bpf.BpfSockOps) int32 {
	if state := newState(ctx); state != 0 {
		result = result<<4 | state
	}
	return 1
}

// sock_ops_bytes leaves in result how many bytes the client of port n has sent once it has closed the connection, or, if
// k is set, how many the server has received.
//
//export sock_ops_bytes
func sock_ops_bytes(ctx *bpf.BpfSockOps) int32 {
	state := newState(ctx)
	if state != bpf.TCPFinWait2 && state != bpf.TCPCloseWait {
		return 1
	}
	sk := ctx.Sk
	if sk == nil {
		return 1
	}
	tcp := (*bpf.BpfTCPSock)(bpf.TCPSock(unsafe.Pointer(sk)))
	if tcp == nil {
		return 1
	}
	if k == 0 {
		result = uint32(tcp.BytesAcked)
	} else {
		result = uint32(tcp.BytesReceived)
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

// sockets are those whose data a program passes, drops, or redirects to the socket at 1, or those it chooses from.
var sockets = bpf.Map[uint32, uint32]{Type: bpf.MapTypeSockmap, MaxEntries: 2}

// msg_verdict drops what a socket sends if it starts with a d, and redirects it to be received if it starts with an r.
//
//export msg_verdict
func msg_verdict(ctx *bpf.SkMsgMd) int32 {
	data := ctx.Data
	if uintptr(data)+1 > uintptr(ctx.DataEnd) {
		return bpf.SkDrop
	}
	switch *(*byte)(data) {
	case 'd':
		return bpf.SkDrop
	case 'r':
		return int32(bpf.MsgRedirectMap(unsafe.Pointer(ctx), unsafe.Pointer(&sockets), 1, bpf.FIngress))
	}
	return bpf.SkPass
}

// end is an end of a connection, by its client's port.
type end struct {
	Port     uint32
	IsServer uint32
}

// ends are the sockets of the connections to port n.
var ends = bpf.Map[end, uint32]{Type: bpf.MapTypeSockhash, MaxEntries: 16}

//export add_ends
func add_ends(ctx *bpf.BpfSockOps) int32 {
	var key end
	switch {
	case ctx.Op == bpf.SockOpsActiveEstablishedCb && bpf.Ntohl(ctx.RemotePort) == n:
		key.Port = ctx.LocalPort
	case ctx.Op == bpf.SockOpsPassiveEstablishedCb && ctx.LocalPort == n:
		key = end{Port: bpf.Ntohl(ctx.RemotePort), IsServer: 1}
	default:
		return 1
	}
	bpf.SockHashUpdate(unsafe.Pointer(ctx), unsafe.Pointer(&ends), unsafe.Pointer(&key), bpf.Any)
	return 1
}

// msg_redirect has the server's end of the connection from port k, if there is one, receive what any socket in ends
// sends.
//
//export msg_redirect
func msg_redirect(ctx *bpf.SkMsgMd) int32 {
	key := end{Port: k, IsServer: 1}
	bpf.MsgRedirectHash(unsafe.Pointer(ctx), unsafe.Pointer(&ends), unsafe.Pointer(&key), bpf.FIngress)
	return bpf.SkPass
}

// skbVerdict drops what a socket receives if it starts with a d, and redirects it with flags if it starts with an r. It
// counts in result what it is given.
func skbVerdict(skb *bpf.SkBuff, flags uint64) int32 {
	var first byte
	bpf.SkbLoadBytes(unsafe.Pointer(skb), 0, unsafe.Pointer(&first), 1)
	action := int32(bpf.SkPass)
	switch first {
	case 'd':
		action = bpf.SkDrop
	case 'r':
		action = int32(bpf.SkRedirectMap(unsafe.Pointer(skb), unsafe.Pointer(&sockets), 1, flags))
	}
	result++
	return action
}

// stream_verdict redirects what a socket receives to be sent, as a proxy does.
//
//export stream_verdict
func stream_verdict(skb *bpf.SkBuff) int32 { return skbVerdict(skb, 0) }

// skb_verdict redirects what a socket receives for another to receive.
//
//export skb_verdict
func skb_verdict(skb *bpf.SkBuff) int32 { return skbVerdict(skb, bpf.FIngress) }

// stream_parser has stream_verdict run for each n bytes that a socket receives.
//
//export stream_parser
func stream_parser(*bpf.SkBuff) int32 { return int32(n) }

// arrivesAt reports whether what a program chooses a socket for arrives at the address a.
func arrivesAt(ctx *bpf.BpfSkLookup, a *shared.Address) bool {
	const ipv6 = 10 // AF_INET6
	ip := [4]uint32{ctx.LocalIP4}
	if ctx.Family == ipv6 {
		ip = ctx.LocalIP6
	}
	return ip == a.IP && uint32(bpf.Htons(uint16(ctx.LocalPort))) == a.Port
}

// choose chooses the socket at key in sockets, and returns bpf_sk_assign's error.
func choose(ctx *bpf.BpfSkLookup, key uint32, flags uint64) int64 {
	sk := bpf.MapLookupElem(unsafe.Pointer(&sockets), unsafe.Pointer(&key))
	if sk == nil {
		return -1
	}
	err := bpf.SkAssign(unsafe.Pointer(ctx), sk, flags)
	bpf.SkRelease(sk)
	return err
}

// lookup_socket has the socket at 0 receive what arrives at the address from, and refuses what arrives at to.
//
//export lookup_socket
func lookup_socket(ctx *bpf.BpfSkLookup) int32 {
	if arrivesAt(ctx, &to) || arrivesAt(ctx, &from) && choose(ctx, 0, 0) != 0 {
		return bpf.SkDrop
	}
	return bpf.SkPass
}

// lookup_exact has the socket at 1, and no other of its port, receive what arrives at the address from, though it chose
// the one at 0 before. It leaves in result the port of the one it chose, and the error of choosing it without a flag.
//
//export lookup_exact
func lookup_exact(ctx *bpf.BpfSkLookup) int32 {
	if !arrivesAt(ctx, &from) {
		return bpf.SkPass
	}
	choose(ctx, 0, 0)
	err := choose(ctx, 1, 0)
	choose(ctx, 1, bpf.SkLookupFReplace|bpf.SkLookupFNoReuseport)
	if sk := ctx.Sk; sk != nil {
		result = sk.SrcPort<<16 | uint32(-err)
	}
	return bpf.SkPass
}

// ethernet is the header of a packet that an interface sends or receives.
type ethernet struct {
	_         [12]byte
	EtherType uint16
}

// datagram is the start of a UDP packet over IPv4 that carries text, after any ethernet header.
type datagram struct {
	_        [9]byte
	Protocol uint8
	_        [2]byte
	SourceIP uint32
	DestIP   uint32
	Source   uint16
	Dest     uint16
	_        [4]byte
	Text     [1]byte
}

// isText reports whether p carries text to port n.
func (p *datagram) isText() bool { return p.Protocol == protocolUDP && p.Dest == bpf.Htons(uint16(n)) }

const (
	etherTypeIPv4 = 0x0800 // ETH_P_IP
	protocolUDP   = 17     // IPPROTO_UDP
)

// textPacket returns what follows the ethernet header of the packet from data to end if it carries text to port n, or
// nil.
func textPacket(data, end uint32) *datagram {
	p := (*ethernet)(unsafe.Pointer(uintptr(data)))
	if uintptr(data)+unsafe.Sizeof(*p) > uintptr(end) || p.EtherType != bpf.Htons(etherTypeIPv4) {
		return nil
	}
	return textDatagram(uintptr(data)+unsafe.Sizeof(*p), uintptr(end))
}

// textDatagram returns the IPv4 packet from data to end if it carries text to port n, or nil.
func textDatagram(data, end uintptr) *datagram {
	p := (*datagram)(unsafe.Pointer(data))
	if data+unsafe.Sizeof(*p) > end || !p.isText() {
		return nil
	}
	return p
}

// letter returns the first letter of the text that skb carries to port n, or 0 if it is another packet.
func letter(skb *bpf.SkBuff) byte {
	p := textPacket(skb.Data, skb.DataEnd)
	if p == nil {
		return 0
	}
	return p.Text[0]
}

// tcxVerdict drops text that starts with a d, passes that which starts with a p, redirects that which starts with an r
// to the interface k with flags, and leaves the rest to the next program.
func tcxVerdict(skb *bpf.SkBuff, flags uint64) int32 {
	switch letter(skb) {
	case 'd':
		return bpf.TCXDrop
	case 'p':
		return bpf.TCXPass
	case 'r':
		return int32(bpf.Redirect(k, flags))
	}
	return bpf.TCXNext
}

//export tc_ingress
func tc_ingress(skb *bpf.SkBuff) int32 { return tcxVerdict(skb, 0) }

//export tc_egress
func tc_egress(skb *bpf.SkBuff) int32 { return tcxVerdict(skb, bpf.FIngress) }

//export tcx_ingress
func tcx_ingress(skb *bpf.SkBuff) int32 { return tcxVerdict(skb, 0) }

//export tcx_egress
func tcx_egress(skb *bpf.SkBuff) int32 { return tcxVerdict(skb, bpf.FIngress) }

// netkitVerdict is tcxVerdict for netkit programs, which has the interface k receive what it redirects.
func netkitVerdict(skb *bpf.SkBuff) int32 {
	switch letter(skb) {
	case 'd':
		return bpf.NetkitDrop
	case 'p':
		return bpf.NetkitPass
	case 'r':
		return int32(bpf.Redirect(k, bpf.FIngress))
	}
	return bpf.NetkitNext
}

//export netkit_primary
func netkit_primary(skb *bpf.SkBuff) int32 { return netkitVerdict(skb) }

//export netkit_peer
func netkit_peer(skb *bpf.SkBuff) int32 { return netkitVerdict(skb) }

// count_texts counts in result the texts that the program before it leaves to it.
//
//export count_texts
func count_texts(skb *bpf.SkBuff) int32 {
	if letter(skb) != 0 {
		result++
	}
	return bpf.TCXNext
}

// capitalize makes the first letter of the text that ctx carries to port n a capital, unless it is a d, and returns
// result, or XDPDrop for a d.
func capitalize(ctx *bpf.XDPMd, result int32) int32 {
	p := textPacket(ctx.Data, ctx.DataEnd)
	if p == nil {
		return bpf.XDPPass
	}
	if p.Text[0] == 'd' {
		return bpf.XDPDrop
	}
	p.Text[0] -= 'a' - 'A'
	return result
}

// isLower reports whether the text that ctx carries to port n starts with a lowercase letter.
func isLower(ctx *bpf.XDPMd) bool {
	p := textPacket(ctx.Data, ctx.DataEnd)
	return p != nil && p.Text[0] >= 'a'
}

// xdp_verdict drops text that starts with a d, and sends the rest back once, capitalized. It counts in result the texts
// that it is given.
//
//export xdp_verdict
func xdp_verdict(ctx *bpf.XDPMd) int32 {
	if textPacket(ctx.Data, ctx.DataEnd) != nil {
		result++
	}
	if !isLower(ctx) {
		return bpf.XDPPass
	}
	return capitalize(ctx, bpf.XDPTx)
}

// devices are the interfaces that toDevices sends text to.
var devices = bpf.Map[uint32, bpf.BpfDevmapVal]{Type: bpf.MapTypeDevmap, MaxEntries: 2}

// toDevices sends lowercase text to the interface at 0 in devices, or as the flags in k say.
func toDevices(ctx *bpf.XDPMd) int32 {
	if !isLower(ctx) {
		return bpf.XDPPass
	}
	return int32(bpf.RedirectMap(unsafe.Pointer(&devices), 0, uint64(k)))
}

//export redirect_to_devices
func redirect_to_devices(ctx *bpf.XDPMd) int32 { return toDevices(ctx) }

//export redirect_frags_to_devices
func redirect_frags_to_devices(ctx *bpf.XDPMd) int32 { return toDevices(ctx) }

// enterDevice capitalizes the text that is redirected to an interface, whose index it leaves in result.
func enterDevice(ctx *bpf.XDPMd) int32 {
	result = ctx.EgressIfindex
	return capitalize(ctx, bpf.XDPPass)
}

//export devmap_entry
func devmap_entry(ctx *bpf.XDPMd) int32 { return enterDevice(ctx) }

//export devmap_frags_entry
func devmap_frags_entry(ctx *bpf.XDPMd) int32 { return enterDevice(ctx) }

// cpus are the CPUs that redirect_to_cpu can have receive text.
var cpus = bpf.Map[uint32, bpf.BpfCpumapVal]{Type: bpf.MapTypeCPUMap, MaxEntries: 2}

// redirect_to_cpu has the CPU k receive lowercase text.
//
//export redirect_to_cpu
func redirect_to_cpu(ctx *bpf.XDPMd) int32 {
	if !isLower(ctx) {
		return bpf.XDPPass
	}
	return int32(bpf.RedirectMap(unsafe.Pointer(&cpus), uint64(k), 0))
}

// cpumap_entry capitalizes the text that is redirected to a CPU, whose number, from 1, it leaves in result.
//
//export cpumap_entry
func cpumap_entry(ctx *bpf.XDPMd) int32 {
	result = bpf.GetSmpProcessorID() + 1
	return capitalize(ctx, bpf.XDPPass)
}

// xdp_frags swaps the first and the last 8 bytes of a packet, whose last ones ctx.DataEnd doesn't reach, and leaves its
// length in result.
//
//export xdp_frags
func xdp_frags(ctx *bpf.XDPMd) int32 {
	var first, last [8]byte
	size := uint32(bpf.XDPGetBuffLen(unsafe.Pointer(ctx)))
	if ctx.DataEnd-ctx.Data >= size {
		return bpf.XDPDrop
	}
	end := size - uint32(len(last))
	if bpf.XDPLoadBytes(unsafe.Pointer(ctx), 0, unsafe.Pointer(&first), uint32(len(first))) != 0 ||
		bpf.XDPLoadBytes(unsafe.Pointer(ctx), end, unsafe.Pointer(&last), uint32(len(last))) != 0 ||
		bpf.XDPStoreBytes(unsafe.Pointer(ctx), 0, unsafe.Pointer(&last), uint32(len(last))) != 0 ||
		bpf.XDPStoreBytes(unsafe.Pointer(ctx), end, unsafe.Pointer(&first), uint32(len(first))) != 0 {
		return bpf.XDPAborted
	}
	result = size
	return bpf.XDPPass
}

// admit drops text to port n that starts with a d, and adds the size of the other packets that carry some to result.
func admit(skb *bpf.SkBuff) int32 {
	p := textDatagram(uintptr(skb.Data), uintptr(skb.DataEnd))
	if p == nil {
		return 1
	}
	if p.Text[0] == 'd' {
		return 0
	}
	result += skb.Len
	return 1
}

//export cgroup_ingress
func cgroup_ingress(skb *bpf.SkBuff) int32 { return admit(skb) }

//export cgroup_egress
func cgroup_egress(skb *bpf.SkBuff) int32 { return admit(skb) }

//export cgroup_skb
func cgroup_skb(skb *bpf.SkBuff) int32 { return admit(skb) }

// mark_socket gives a new socket the mark k and the priority n.
//
//export mark_socket
func mark_socket(ctx *bpf.BpfSock) int32 {
	ctx.Mark = k
	ctx.Priority = n
	return 1
}

// isCounted reports whether ctx is a UDP socket of the process n.
func isCounted(ctx *bpf.BpfSock) bool {
	return ctx.Protocol == protocolUDP && uint32(bpf.GetCurrentPidTgid()>>32) == n
}

// open_socket counts the open sockets in result, and refuses one more than k.
//
//export open_socket
func open_socket(ctx *bpf.BpfSock) int32 {
	if !isCounted(ctx) {
		return 1
	}
	if result == k {
		return 0
	}
	result++
	return 1
}

// close_socket stops counting a socket.
//
//export close_socket
func close_socket(ctx *bpf.BpfSock) int32 {
	if isCounted(ctx) {
		result--
	}
	return 1
}

// refuse_socket refuses a socket with EACCES.
//
//export refuse_socket
func refuse_socket(ctx *bpf.BpfSock) int32 {
	if !isCounted(ctx) {
		return 1
	}
	bpf.SetRetval(-13)
	return 0
}

// bound refuses the port of from to a socket, and leaves the port of another one in result, if they are at from's IP.
func bound(ctx *bpf.BpfSock, at bool) int32 {
	if !at {
		return 1
	}
	if uint32(bpf.Htons(uint16(ctx.SrcPort))) == from.Port {
		return 0
	}
	result = ctx.SrcPort
	return 1
}

//export post_bind4
func post_bind4(ctx *bpf.BpfSock) int32 { return bound(ctx, ctx.SrcIP4 == from.IP[0]) }

//export post_bind6
func post_bind6(ctx *bpf.BpfSock) int32 { return bound(ctx, ctx.SrcIP6 == from.IP) }

// device refuses all but reading the character device k:n, and leaves in result what it is asked for.
//
//export device
func device(ctx *bpf.BpfCgroupDevCtx) int32 {
	if ctx.Major != k || ctx.Minor != n {
		return 1
	}
	result = ctx.AccessType
	if ctx.AccessType>>16 != bpf.DevcgAccRead || ctx.AccessType&0xffff != bpf.DevcgDevChar {
		return 0
	}
	return 1
}

// sysctl leaves in result the ip_default_ttl that is read or written. It refuses one over k, and makes one under n 64.
//
//export sysctl
func sysctl(ctx *bpf.BpfSysctl) int32 {
	var name [16]byte
	bpf.SysctlGetName(unsafe.Pointer(ctx), unsafe.Pointer(&name), uint64(len(name)), bpf.FSysctlBaseName)
	if string(name[:]) != "ip_default_ttl\x00\x00" {
		return 1
	}
	var text [8]byte
	if ctx.Write == 0 {
		bpf.SysctlGetCurrentValue(unsafe.Pointer(ctx), unsafe.Pointer(&text), uint64(len(text)))
	} else {
		bpf.SysctlGetNewValue(unsafe.Pointer(ctx), unsafe.Pointer(&text), uint64(len(text)))
	}
	var ttl uint64
	bpf.Strtoul(unsafe.Pointer(&text), uint64(len(text)), 10, unsafe.Pointer(&ttl))
	result = uint32(ttl)
	if ctx.Write == 0 {
		return 1
	}
	if result > k {
		return 0
	}
	if result < n {
		least := [2]byte{'6', '4'}
		bpf.SysctlSetNewValue(unsafe.Pointer(ctx), unsafe.Pointer(&least), uint64(len(least)))
	}
	return 1
}

// The options of UDP sockets that set_option and get_option change: IP_TTL, and one that the kernel doesn't have.
const (
	levelIP, optionTTL = 0, 2
	levelOwn           = 1000
)

// optionValue returns the value of the UDP socket's option that ctx is for, or nil if it is shorter than 4 bytes.
func optionValue(ctx *bpf.BpfSockopt) *uint32 {
	if ctx.Sk.Protocol != protocolUDP || uintptr(unsafe.Add(ctx.Optval, 4)) > uintptr(ctx.OptvalEnd) {
		return nil
	}
	return (*uint32)(ctx.Optval)
}

// set_option refuses an IP_TTL over k, and makes one under n n. It leaves the value of its own option in result.
//
//export set_option
func set_option(ctx *bpf.BpfSockopt) int32 {
	value := optionValue(ctx)
	switch {
	case value == nil:
	case ctx.Level == levelIP && ctx.Optname == optionTTL:
		if *value > k {
			return 0
		}
		*value = max(*value, n)
	case ctx.Level == levelOwn:
		result = *value
		ctx.Optlen = -1 // the kernel is not to set it
	}
	return 1
}

// get_option refuses to give IP_TTL if k is 0, or else adds n to what the kernel gives. The value of its own option is k.
//
//export get_option
func get_option(ctx *bpf.BpfSockopt) int32 {
	value := optionValue(ctx)
	switch {
	case value == nil:
	case ctx.Level == levelIP && ctx.Optname == optionTTL:
		if k == 0 {
			return 0
		}
		*value += n
	case ctx.Level == levelOwn:
		*value = k
		ctx.Retval = 0 // the kernel's error
	}
	return 1
}

// group are the sockets that share a port, which reuseport_select and reuseport_migrate choose from.
var group = bpf.Map[uint32, uint32]{Type: bpf.MapTypeReuseportSockarray, MaxEntries: 2}

// reuseport_select gives a text to the socket of group whose number it starts with, and drops one that starts with a d.
//
//export reuseport_select
func reuseport_select(ctx *bpf.SkReuseportMd) int32 {
	const header = 8 // of UDP
	if uintptr(unsafe.Add(ctx.Data, header+1)) > uintptr(ctx.DataEnd) {
		return bpf.SkPass
	}
	first := *(*byte)(unsafe.Add(ctx.Data, header))
	if first == 'd' {
		return bpf.SkDrop
	}
	key := uint32(first - '0')
	if bpf.SkSelectReuseport(unsafe.Pointer(ctx), unsafe.Pointer(&group), unsafe.Pointer(&key), 0) != 0 {
		return bpf.SkDrop
	}
	return bpf.SkPass
}

// reuseport_migrate gives a new connection to the socket at 0 in group, and one whose socket closes to that at 1.
//
//export reuseport_migrate
func reuseport_migrate(ctx *bpf.SkReuseportMd) int32 {
	key := uint32(0)
	if ctx.MigratingSk != nil {
		key = 1
	}
	if bpf.SkSelectReuseport(unsafe.Pointer(ctx), unsafe.Pointer(&group), unsafe.Pointer(&key), 0) != 0 {
		return bpf.SkDrop
	}
	return bpf.SkPass
}

// dissect gives the kernel the addresses of a UDP packet over IPv4, and, unless k is set, its ports. It drops others.
//
//export dissect
func dissect(skb *bpf.SkBuff) int32 {
	keys := skb.FlowKeys
	offset := uintptr(keys.Nhoff)
	if offset > 0xffff-unsafe.Sizeof(datagram{}) { // which the verifier has to know
		return bpf.FlowDissectorDrop
	}
	start := uintptr(skb.Data) + offset
	p := (*datagram)(unsafe.Pointer(start))
	if start+unsafe.Sizeof(*p) > uintptr(skb.DataEnd) || p.Protocol != protocolUDP {
		return bpf.FlowDissectorDrop
	}
	keys.Thoff = keys.Nhoff + 20
	keys.AddrProto = etherTypeIPv4
	keys.IPProto = p.Protocol
	*keys.Ipv4Src() = p.SourceIP
	*keys.Ipv4Dst() = p.DestIP
	if k == 0 {
		keys.Sport = p.Source
		keys.Dport = p.Dest
	}
	return bpf.FlowDissectorOK
}

// leave_dissection counts in result the packets that it leaves to the kernel to dissect.
//
//export leave_dissection
func leave_dissection(*bpf.SkBuff) int32 {
	result++
	return bpf.FlowDissectorContinue
}

// hash_packet returns a packet's hash, for which the kernel dissects it.
//
//export hash_packet
func hash_packet(skb *bpf.SkBuff) int32 { return int32(bpf.GetHashRecalc(unsafe.Pointer(skb))) }

// bpfCoreBpfNfCtx is struct bpf_nf_ctx, a netfilter program's context.
type bpfCoreBpfNfCtx struct {
	State *bpfCoreNfHookState
	Skb   *bpfCoreSkBuff
}

// bpfCoreNfHookState is struct nf_hook_state.
type bpfCoreNfHookState struct {
	Hook uint8
}

// bpfCoreSkBuff is struct sk_buff.
type bpfCoreSkBuff struct {
	Len uint32
}

func bpfKfuncBpfDynptrFromSkb(skb *bpfCoreSkBuff, flags uint64, p *bpf.BpfDynptr) int32

// nf_verdict drops text that starts with a d, and leaves in result the hook that it runs at.
//
//export nf_verdict
func nf_verdict(ctx *bpfCoreBpfNfCtx) int32 {
	var packet bpf.BpfDynptr
	var p datagram
	if bpfKfuncBpfDynptrFromSkb(ctx.Skb, 0, &packet) != 0 ||
		bpf.DynptrRead(unsafe.Pointer(&p), uint32(unsafe.Sizeof(p)), unsafe.Pointer(&packet), 0, 0) != 0 || !p.isText() {
		return bpf.NfAccept
	}
	result = uint32(ctx.State.Hook)
	if p.Text[0] == 'd' {
		return bpf.NfDrop
	}
	return bpf.NfAccept
}

// routed drops text that starts with a d, and adds the size of the other packets that carry some to result.
func routed(skb *bpf.SkBuff) int32 {
	if admit(skb) == 0 {
		return bpf.LwtDrop
	}
	return bpf.LwtOK
}

//export route_in
func route_in(skb *bpf.SkBuff) int32 { return routed(skb) }

//export route_out
func route_out(skb *bpf.SkBuff) int32 { return routed(skb) }

// ipv4 is an IPv4 header.
type ipv4 struct {
	VersionLength uint8
	_             uint8
	Length        uint16
	_             [4]byte
	TTL           uint8
	Protocol      uint8
	Checksum      uint16
	Source, Dest  uint32
}

// route_xmit drops text that starts with a d, sends that which starts with an r to the address in to instead, inside
// another packet, and capitalizes the rest.
//
//export route_xmit
func route_xmit(skb *bpf.SkBuff) int32 {
	p := textDatagram(uintptr(skb.Data), uintptr(skb.DataEnd))
	if p == nil {
		return bpf.LwtOK
	}
	switch p.Text[0] {
	case 'd':
		return bpf.LwtDrop
	case 'r':
		const protocolIPIP = 4
		outer := ipv4{VersionLength: 4<<4 | 5, TTL: 64, Protocol: protocolIPIP, Source: to.IP[0], Dest: to.IP[0]}
		outer.Length = bpf.Htons(uint16(skb.Len) + uint16(unsafe.Sizeof(outer)))
		if bpf.LwtPushEncap(unsafe.Pointer(skb), bpf.LwtEncapIP, unsafe.Pointer(&outer), uint32(unsafe.Sizeof(outer))) != 0 {
			return bpf.LwtDrop
		}
		return bpf.LwtReroute
	}
	p.Text[0] -= 'a' - 'A'
	return bpf.LwtOK
}

// segmented is the start of a UDP packet over IPv6 that carries text by way of another address.
type segmented struct {
	_    [40 + 8 + 2*16 + 2]byte
	Dest uint16
	_    [4]byte
	Text [1]byte
}

// route_segment drops text that starts with a d, and sends the rest on through the host in to, counting it in result.
//
//export route_segment
func route_segment(skb *bpf.SkBuff) int32 {
	p := (*segmented)(unsafe.Pointer(uintptr(skb.Data)))
	if uintptr(skb.Data)+unsafe.Sizeof(*p) > uintptr(skb.DataEnd) || p.Dest != bpf.Htons(uint16(n)) {
		return bpf.LwtOK
	}
	const endX = 2 // SEG6_LOCAL_ACTION_END_X
	if p.Text[0] == 'd' ||
		bpf.LwtSeg6Action(unsafe.Pointer(skb), endX, unsafe.Pointer(&to.IP), uint32(unsafe.Sizeof(to.IP))) != 0 {
		return bpf.LwtDrop
	}
	result++
	return bpf.LwtRedirect
}
