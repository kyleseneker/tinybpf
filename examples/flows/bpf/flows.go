// SPDX-License-Identifier: Apache-2.0
// Copyright The OpenTelemetry Authors
// Copyright Red Hat / IBM
// Copyright Grafana Labs
//
// Changed from the original: ported from C to Go (see LICENSE in this directory).

// Compiled by TinyGo; see flows_stub.go for the standard-Go IDE placeholder.
//
// A port of the network flow monitor from OpenTelemetry eBPF Instrumentation (see LICENSE in this directory): TC
// programs on ingress and egress add each packet to the packets and bytes of its flow in a hash map, holding the spin
// lock in the flow's value, and send a flow they cannot insert to userspace through a ring buffer.

//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	discard = 1
	submit  = 0

	// Directions, as field 61 in https://www.iana.org/assignments/ipfix/ipfix.xhtml.
	ingress = 0
	egress  = 1
	unknown = 255

	// TCP flags, as RFC 9293 and https://www.iana.org/assignments/ipfix/ipfix.xhtml.
	finFlag = 0x01
	synFlag = 0x02
	rstFlag = 0x04
	pshFlag = 0x08
	ackFlag = 0x10
	urgFlag = 0x20
	eceFlag = 0x40
	cwrFlag = 0x80
	// Flags of its own the monitor exports.
	synAckFlag = 0x100
	finAckFlag = 0x200
	rstAckFlag = 0x400

	// In connInitiatorKey, which of the sorted ip:ports initiated the connection.
	initiatorLow  = 1
	initiatorHigh = 2

	// In flowMetrics, who initiated the connection.
	initiatorSrc = 1
	initiatorDst = 2

	initiatorUnknown = 0

	portGuessingOrdinal = 1 // portGuessing: guess the direction from the order of the ports

	ethPIP     = 0x0800 // ETH_P_IP
	ethPIPv6   = 0x86DD // ETH_P_IPV6
	ipprotoTCP = 6
	ipprotoUDP = 17

	errnoEEXIST = 17

	cacheMaxFlows = 5000 // OBI's default size of the maps userspace sizes
)

// flowMetrics matches flow_metrics: the packets and bytes of a flow, when it was first and last seen, and the lock
// that serializes the programs updating it on several CPUs.
type flowMetrics struct {
	Bytes uint64
	// The first and last packet's times, as bpf_ktime_get_ns gives them.
	StartMonoTimeNs uint64
	EndMonoTimeNs   uint64
	Packets         uint32
	Flags           uint16 // the TCP flags seen
	IfaceDirection  uint8  // ingress or egress
	Initiator       uint8  // initiatorSrc or initiatorDst
	// The positive errno of the failed map insertion that sent the flow through the ring buffer, or 0.
	Errno uint8
	_     [3]uint8
	Lock  bpf.BpfSpinLock
}

// flowID matches flow_id, the attributes that identify a flow. An IPv4 address is an IPv6 address with the prefix
// ::ffff/96, as RFC 4038 describes.
type flowID struct {
	SrcIP             [16]byte
	DstIP             [16]byte
	IfIndex           uint32
	EthProtocol       uint16
	SrcPort           uint16
	DstPort           uint16
	TransportProtocol uint8
	_                 [1]uint8
}

// flowRecord matches flow_record, a flow sent through the ring buffer when it could not be added to aggregatedFlows.
type flowRecord struct {
	Metrics flowMetrics
	ID      flowID
	_       [4]uint8
}

// packetCount matches packet_count: the packets seen, those that reached neither map, and those whose flow another
// CPU inserted first.
type packetCount struct {
	Total      uint64
	Ignored    uint64
	Collisions uint64
}

// connInitiatorKey matches conn_initiator_key: a connection's endpoints ordered by address, then port, so that both
// directions of a connection have the same key.
type connInitiatorKey struct {
	LowIP      [16]byte
	HighIP     [16]byte
	LowIPPort  uint16
	HighIPPort uint16
}

// directFlows takes the flows that could not be added to aggregatedFlows.
var directFlows = bpf.MapDef{
	Type:       bpf.MapTypeRingbuf,
	MaxEntries: 1 << 20,
}

// aggregatedFlows holds the metrics of each flow; userspace can resize it.
var aggregatedFlows = bpf.Map[flowID, flowMetrics]{
	Type:       bpf.MapTypeHash,
	MaxEntries: cacheMaxFlows,
	MapFlags:   bpf.FNoPrealloc,
}

// flowPacketStats counts the packets that reach neither map.
var flowPacketStats = bpf.Map[uint32, packetCount]{
	Type:       bpf.MapTypePerCPUArray,
	MaxEntries: 1,
}

// flowDirections holds the direction of each flow whose first packet's TCP flags gave it; userspace can resize it.
var flowDirections = bpf.Map[flowID, uint8]{
	Type:       bpf.MapTypeLRUHash,
	MaxEntries: cacheMaxFlows,
}

// connInitiators holds which endpoint, initiatorLow or initiatorHigh, initiated each connection; userspace can resize
// it.
var connInitiators = bpf.Map[connInitiatorKey, uint8]{
	Type:       bpf.MapTypeLRUHash,
	MaxEntries: cacheMaxFlows,
}

// sampling, traceMessages, and portGuessing are set by userspace before load, read-only once loaded, as C's volatile
// const options, so the verifier knows their values.
//
// sampling, when not 0, has the programs monitor 1 in sampling packets.
//
//go:section .rodata
var sampling uint32

// traceMessages, when not 0, prints failed insertions to the trace pipe.
//
//go:section .rodata
var traceMessages uint8

// portGuessing is portGuessingOrdinal to guess the direction of a flow without TCP flags.
//
//go:section .rodata
var portGuessing uint8

// bpfCore__SkBuff names the fields of struct __sk_buff, the context of a TC program, this program reads.
type bpfCore__SkBuff struct { //nolint:revive // kernel type name
	Len     uint32
	Ifindex uint32
	Data    uint32
	DataEnd uint32
	GsoSegs uint32
}

// ethHdr is struct ethhdr.
type ethHdr struct {
	Dest, Source [6]byte
	Proto        uint16
}

// ipHdr is struct iphdr.
type ipHdr struct {
	VersionIHL, Tos uint8
	TotLen, ID      uint16
	FragOff         uint16
	TTL, Protocol   uint8
	Check           uint16
	Saddr, Daddr    uint32
}

// ipv6Hdr is struct ipv6hdr.
type ipv6Hdr struct {
	PriorityVersion uint8
	FlowLbl         [3]uint8
	PayloadLen      uint16
	Nexthdr         uint8
	HopLimit        uint8
	Saddr, Daddr    [16]byte
}

// tcpHdr is struct tcphdr, with its bit fields as the bytes that hold them.
type tcpHdr struct {
	Source, Dest uint16
	Seq, AckSeq  uint32
	Doff         uint8 // the header length in words, in the high 4 bits
	Flags        uint8 // FIN, SYN, RST, PSH, ACK, URG, ECE, and CWR, from the low bit
	Window       uint16
	Check        uint16
	UrgPtr       uint16
}

// udpHdr is struct udphdr.
type udpHdr struct {
	Source, Dest, Len, Check uint16
}

// setFlags adds the connection information in a TCP header's flags to flags.
func setFlags(th *tcpHdr, flags *uint16) {
	ack, syn, fin, rst := th.Flags&ackFlag != 0, th.Flags&synFlag != 0, th.Flags&finFlag != 0, th.Flags&rstFlag != 0
	switch {
	case ack && syn:
		// Server to client, in the 3-way handshake.
		*flags |= synAckFlag
	case ack && fin:
		// Graceful termination from the server.
		*flags |= finAckFlag
	case ack && rst:
		// Abrupt termination.
		*flags |= rstAckFlag
	case fin:
		*flags |= finFlag
	case syn:
		*flags |= synFlag
	case rst:
		*flags |= rstFlag
	case th.Flags&pshFlag != 0:
		*flags |= pshFlag
	case th.Flags&urgFlag != 0:
		*flags |= urgFlag
	case th.Flags&eceFlag != 0:
		*flags |= eceFlag
	case th.Flags&cwrFlag != 0:
		*flags |= cwrFlag
	}
}

// ipv4In6 returns the IPv4 address addr, in network byte order, as the IPv6 address ::ffff:addr.
func ipv4In6(addr uint32) [16]byte {
	ip := [16]byte{10: 0xff, 11: 0xff}
	*(*uint32)(unsafe.Pointer(&ip[12])) = addr
	return ip
}

// fillIPHdr sets the flow fields of id from the IPv4 header at ip.
func fillIPHdr(ip, dataEnd uintptr, id *flowID, flags *uint16, segHdrLen *uint32) int {
	if ip+unsafe.Sizeof(ipHdr{}) > dataEnd {
		return discard
	}
	h := (*ipHdr)(unsafe.Pointer(ip))
	id.SrcIP = ipv4In6(h.Saddr)
	id.DstIP = ipv4In6(h.Daddr)
	id.TransportProtocol = h.Protocol
	id.SrcPort = 0
	id.DstPort = 0
	// The IPv4 header is of variable length: options follow its fixed part.
	ipHdrLen := uint32(h.VersionIHL&0x0f) * 4
	if ipHdrLen < uint32(unsafe.Sizeof(ipHdr{})) {
		return submit
	}
	switch h.Protocol {
	case ipprotoTCP:
		tcp := ip + uintptr(ipHdrLen)
		if tcp+unsafe.Sizeof(tcpHdr{}) <= dataEnd {
			th := (*tcpHdr)(unsafe.Pointer(tcp))
			id.SrcPort = bpf.Ntohs(th.Source)
			id.DstPort = bpf.Ntohs(th.Dest)
			setFlags(th, flags)
			*segHdrLen = uint32(unsafe.Sizeof(ethHdr{})) + ipHdrLen + uint32(th.Doff>>4)*4
		}
	case ipprotoUDP:
		udp := ip + uintptr(ipHdrLen)
		if udp+unsafe.Sizeof(udpHdr{}) <= dataEnd {
			uh := (*udpHdr)(unsafe.Pointer(udp))
			id.SrcPort = bpf.Ntohs(uh.Source)
			id.DstPort = bpf.Ntohs(uh.Dest)
		}
	}
	return submit
}

// fillIPv6Hdr sets the flow fields of id from the IPv6 header at ip.
func fillIPv6Hdr(ip, dataEnd uintptr, id *flowID, flags *uint16, segHdrLen *uint32) int {
	if ip+unsafe.Sizeof(ipv6Hdr{}) > dataEnd {
		return discard
	}
	h := (*ipv6Hdr)(unsafe.Pointer(ip))
	id.SrcIP = h.Saddr
	id.DstIP = h.Daddr
	id.TransportProtocol = h.Nexthdr
	id.SrcPort = 0
	id.DstPort = 0
	switch h.Nexthdr {
	case ipprotoTCP:
		tcp := ip + unsafe.Sizeof(ipv6Hdr{})
		if tcp+unsafe.Sizeof(tcpHdr{}) <= dataEnd {
			th := (*tcpHdr)(unsafe.Pointer(tcp))
			id.SrcPort = bpf.Ntohs(th.Source)
			id.DstPort = bpf.Ntohs(th.Dest)
			setFlags(th, flags)
			*segHdrLen = uint32(unsafe.Sizeof(ethHdr{})+unsafe.Sizeof(ipv6Hdr{})) + uint32(th.Doff>>4)*4
		}
	case ipprotoUDP:
		udp := ip + unsafe.Sizeof(ipv6Hdr{})
		if udp+unsafe.Sizeof(udpHdr{}) <= dataEnd {
			uh := (*udpHdr)(unsafe.Pointer(udp))
			id.SrcPort = bpf.Ntohs(uh.Source)
			id.DstPort = bpf.Ntohs(uh.Dest)
		}
	}
	return submit
}

// fillEthHdr sets the flow fields of id from the Ethernet header at eth and the headers it carries.
func fillEthHdr(eth, dataEnd uintptr, id *flowID, flags *uint16, segHdrLen *uint32) int {
	if eth+unsafe.Sizeof(ethHdr{}) > dataEnd {
		return discard
	}
	id.EthProtocol = bpf.Ntohs((*ethHdr)(unsafe.Pointer(eth)).Proto)
	switch id.EthProtocol {
	case ethPIP:
		return fillIPHdr(eth+unsafe.Sizeof(ethHdr{}), dataEnd, id, flags, segHdrLen)
	case ethPIPv6:
		return fillIPv6Hdr(eth+unsafe.Sizeof(ethHdr{}), dataEnd, id, flags, segHdrLen)
	}
	// Other ethertypes leave the rest of the flow id zero.
	id.SrcIP = [16]byte{}
	id.DstIP = [16]byte{}
	id.TransportProtocol = 0
	id.SrcPort = 0
	id.DstPort = 0
	return submit
}

// skbWireSize returns the packets and bytes of an skb as they are on the wire. GRO (receive) and TSO/GSO (send) hand
// the hooks one skb for several TCP segments, with one set of headers where the wire has one per segment, so skb.Len
// and a count of 1 miss (gso_segs - 1) packets and that many copies of the headers. segHdrLen is the L2 + L3 + L4
// header length of a segment, or 0 when unknown, when the skb is counted as is. On a kernel whose __sk_buff has no
// gso_segs, the CO-RE check is false at load time, the read is never verified, and every skb counts as one packet.
func skbWireSize(skb *bpfCore__SkBuff, segHdrLen uint32) (packets uint32, bytes uint64) {
	segs := uint32(1)
	if bpf.CoreFieldExists(unsafe.Pointer(&skb.GsoSegs)) != 0 {
		segs = skb.GsoSegs
	}
	packets, bytes = 1, uint64(skb.Len)
	if segHdrLen > 0 && segs > 1 {
		packets = segs
		bytes += uint64(segs-1) * uint64(segHdrLen)
	}
	return packets, bytes
}

// addToFlow adds a packet to a flow's metrics, holding the flow's lock. The counters are added atomically as well,
// because OBI's socket filter version of this program, which has no lock, shares them.
func addToFlow(flow *flowMetrics, packets uint32, bytes, now uint64, flags uint16) {
	flow.Lock.Lock()
	atomic.AddUint32(&flow.Packets, packets)
	atomic.AddUint64(&flow.Bytes, bytes)
	if flow.EndMonoTimeNs < now {
		flow.EndMonoTimeNs = now
	}
	if flow.Flags&flags != flags {
		flow.Flags |= flags
	}
	flow.Lock.Unlock()
}

// insertFlow adds a new flow to aggregatedFlows, or, when another CPU inserted it first, adds the new flow's packet
// to it.
func insertFlow(id *flowID, newFlow *flowMetrics, packetStats *packetCount) int64 {
	ret := aggregatedFlows.Update(id, newFlow, bpf.NoExist)
	if ret != -errnoEEXIST {
		return ret
	}
	flow := aggregatedFlows.Lookup(id)
	if flow == nil {
		// Userspace deleted the entry since the insertion failed.
		return ret
	}
	addToFlow(flow, newFlow.Packets, newFlow.Bytes, newFlow.EndMonoTimeNs, newFlow.Flags)
	if packetStats != nil {
		packetStats.Collisions++
	}
	return 0
}

// compareIPv6 compares the source and destination addresses of a flow, which are IPv6 because IPv4 addresses are
// encoded as IPv6 in the flow id.
func compareIPv6(id *flowID) int32 {
	src := (*[4]uint32)(unsafe.Pointer(&id.SrcIP))
	dst := (*[4]uint32)(unsafe.Pointer(&id.DstIP))
	for i := range 4 {
		if diff := int32(src[i] - dst[i]); diff != 0 {
			return diff
		}
	}
	return 0
}

// fillConnInitiatorKey sets key to the flow's endpoints (ip:port) ordered numerically into a lower and a higher one,
// so that requests and responses have the same key, and reports whether the lower one is the source.
func fillConnInitiatorKey(id *flowID, key *connInitiatorKey) bool {
	cmp := compareIPv6(id)
	if cmp < 0 {
		key.LowIP = id.SrcIP
		key.LowIPPort = id.SrcPort
		key.HighIP = id.DstIP
		key.HighIPPort = id.DstPort
		return true
	}
	// Equal addresses are ordered by port.
	key.HighIP = id.SrcIP
	key.LowIP = id.DstIP
	if cmp > 0 || id.SrcPort > id.DstPort {
		key.HighIPPort = id.SrcPort
		key.LowIPPort = id.DstPort
		return false
	}
	key.LowIPPort = id.SrcPort
	key.HighIPPort = id.DstPort
	return true
}

// getConnectionInitiator returns initiatorSrc or initiatorDst, or initiatorUnknown if the connection's initiator
// could not be found, which OBI's userspace pipeline then guesses.
func getConnectionInitiator(id *flowID, flags uint16) uint8 {
	var initiatorKey connInitiatorKey
	// The key orders the endpoints; the initiator is the low or the high one.
	lowIsSrc := fillConnInitiatorKey(id, &initiatorKey)
	initiatorIndex := uint8(initiatorUnknown)
	if initiator := connInitiators.Lookup(&initiatorKey); initiator != nil {
		initiatorIndex = *initiator
	} else {
		switch {
		case flags&(synFlag|ackFlag) == synFlag|ackFlag:
			// The server sends SYN and ACK to the client, so the initiator is the destination.
			initiatorIndex = initiatorLow
			if lowIsSrc {
				initiatorIndex = initiatorHigh
			}
		case flags&synFlag != 0:
			// The client sends SYN to the server, so the initiator is the source.
			initiatorIndex = initiatorHigh
			if lowIsSrc {
				initiatorIndex = initiatorLow
			}
		}
		if initiatorIndex != initiatorUnknown {
			connInitiators.Update(&initiatorKey, &initiatorIndex, bpf.NoExist)
		}
	}

	// Forget the connection at its FIN or RST.
	if flags&(finFlag|rstFlag|finAckFlag|rstAckFlag) != 0 {
		connInitiators.Delete(&initiatorKey)
	}

	switch initiatorIndex {
	case initiatorLow:
		if lowIsSrc {
			return initiatorSrc
		}
		return initiatorDst
	case initiatorHigh:
		if lowIsSrc {
			return initiatorDst
		}
		return initiatorSrc
	}
	return initiatorUnknown
}

// flowMonitor adds the packet in skb to its flow.
func flowMonitor(skb *bpfCore__SkBuff) int32 {
	// With sampling set, parse only 1 in sampling packets.
	if sampling != 0 && bpf.GetPrandomU32()%sampling != 0 {
		return bpf.TCActUnspec
	}
	data, dataEnd := uintptr(skb.Data), uintptr(skb.DataEnd)

	var id flowID
	var flags uint16
	var segHdrLen uint32
	if fillEthHdr(data, dataEnd, &id, &flags, &segHdrLen) == discard {
		return bpf.TCActUnspec
	}
	packets, bytes := skbWireSize(skb, segHdrLen)
	id.IfIndex = skb.Ifindex

	currentTime := bpf.KtimeGetNs()

	key := uint32(0)
	packetStats := flowPacketStats.Lookup(&key)
	if packetStats != nil {
		packetStats.Total++
	}

	if aggregateFlow := aggregatedFlows.Lookup(&id); aggregateFlow != nil {
		addToFlow(aggregateFlow, packets, bytes, currentTime, flags)
	} else {
		// The flow is new.
		newFlow := flowMetrics{
			Packets:         packets,
			Bytes:           bytes,
			StartMonoTimeNs: currentTime,
			EndMonoTimeNs:   currentTime,
			Flags:           flags,
			IfaceDirection:  unknown,
			Initiator:       initiatorUnknown,
		}
		if direction := flowDirections.Lookup(&id); direction != nil {
			// The direction a previous flow of the connection was given.
			newFlow.IfaceDirection = *direction
		} else {
			switch {
			case flags&synAckFlag == synAckFlag:
				// SYN and ACK: someone else initiated the connection, so this is ingress.
				newFlow.IfaceDirection = ingress
			case flags&synFlag == synFlag:
				// SYN alone: this host initiated the connection, so this is egress.
				newFlow.IfaceDirection = egress
			}
			if newFlow.IfaceDirection != unknown {
				// Save the direction the TCP flags gave; errors are ignored.
				flowDirections.Update(&id, &newFlow.IfaceDirection, bpf.NoExist)
			} else if portGuessing == portGuessingOrdinal {
				// For connections already started or whose first packets were lost, and for UDP.
				newFlow.IfaceDirection = ingress
				if id.SrcPort > id.DstPort {
					newFlow.IfaceDirection = egress
				}
			}
		}

		newFlow.Initiator = getConnectionInitiator(&id, flags)

		if ret := insertFlow(&id, &newFlow, packetStats); ret != 0 {
			// Usually -EBUSY or -E2BIG. Send the single-packet flow through the ring buffer: at worst, flows that
			// aggregate different packets of one connection, which userspace can aggregate again.
			if traceMessages != 0 {
				bpf.Printk("error adding flow, ret=%d, bytes=%d\x00", uint64(ret), uint64(skb.Len), 0)
			}
			newFlow.Errno = uint8(-ret)
			record := (*flowRecord)(bpf.RingbufReserve(unsafe.Pointer(&directFlows), uint64(unsafe.Sizeof(flowRecord{})), 0))
			if record != nil {
				record.ID = id
				record.Metrics = newFlow
				bpf.RingbufSubmit(unsafe.Pointer(record), 0)
			} else {
				if traceMessages != 0 {
					bpf.Printk("couldn't reserve space in the ringbuf. Dropping flow. Bytes=%d\x00", uint64(skb.Len), 0, 0)
				}
				if packetStats != nil {
					packetStats.Ignored++
				}
			}
		}
	}

	// Forget the direction of a connection at its FIN or RST.
	if flags&(finFlag|rstFlag|finAckFlag|rstAckFlag) != 0 {
		flowDirections.Delete(&id)
	}
	return bpf.TCActUnspec
}

// obi_ingress_flow_parse monitors the packets an interface receives.
//
//export obi_ingress_flow_parse
func obi_ingress_flow_parse(ctx unsafe.Pointer) int32 { //nolint:revive // the C program's name
	skb := (*bpfCore__SkBuff)(ctx)
	return flowMonitor(skb)
}

// obi_egress_flow_parse monitors the packets an interface sends.
//
//export obi_egress_flow_parse
func obi_egress_flow_parse(ctx unsafe.Pointer) int32 { //nolint:revive // the C program's name
	skb := (*bpfCore__SkBuff)(ctx)
	return flowMonitor(skb)
}

func main() {}
