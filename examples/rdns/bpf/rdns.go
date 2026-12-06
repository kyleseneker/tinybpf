// SPDX-License-Identifier: Apache-2.0
// Copyright The OpenTelemetry Authors
//
// Changed from the original: ported from C to Go (see LICENSE in this directory).

// Compiled by TinyGo; see rdns_stub.go for the standard-Go IDE placeholder.
//
// A port of the reverse DNS tracker from OpenTelemetry eBPF Instrumentation (see LICENSE in this directory): an XDP
// program finds the UDP packets from port 53 and tail calls, through a program array, a second program that checks
// that the packet looks like a DNS response and sends it to userspace through a ring buffer. For reference, see
// https://datatracker.ietf.org/doc/html/rfc1035.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// Bit offsets and masks of the DNS header's flags.
const (
	qrOffset     = 7   // Query/Response flag offset
	opcodeOffset = 3   // Operation code offset
	opcodeMask   = 0xf // Operation code mask
	aaOffset     = 2   // Authoritative Answer flag offset
	tcOffset     = 1   // TrunCation flag offset
	rdOffset     = 0   // Recursion Desired flag offset
	raOffset     = 7   // Recursion Available flag offset
	zOffset      = 4   // Reserved field offset
	zMask        = 0x7 // Reserved field mask
	rcodeOffset  = 0   // Response code offset
	rcodeMask    = 0xf // Response code mask
)

const (
	qrResponse = 1 // a response, in the Query/Response flag
	opQuery    = 0 // a standard query, in the operation code

	dnsHeaderSize = 6 * 2 // the DNS header is made of 6 16-bit words
	rbRecordLen   = 256   // Maximum record length for ring buffer
	dnsPort       = 53    // Standard DNS port
	udpHdrSize    = 8     // sizeof(struct udphdr)
	dnsHdrSize    = 12

	ethPIP     = 0x0800 // ETH_P_IP
	ethPIPv6   = 0x86dd // ETH_P_IPV6
	ipprotoUDP = 17

	// IPv6 extension headers.
	ipprotoHopopts  = 0
	ipprotoRouting  = 43
	ipprotoFragment = 44
	ipprotoDstopts  = 60

	tailParseDNSResponse = 0 // the index of parse_dns_response in rdnsXdpProgs
)

// ringBuffer sends the DNS responses to userspace.
var ringBuffer = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 256 * 1024}

// dataOffStorage holds the offset of a DNS response's UDP header, for dns_response_tracker to pass it to the
// program it tail calls, as SCRATCH_MEM_TYPED(data_off, __u32) declares in C.
var dataOffStorage = bpf.Map[uint32, uint32]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}

// rdnsXdpProgs holds the programs dns_response_tracker tail calls.
var rdnsXdpProgs = bpf.ProgArray{
	MaxEntries: 1,
	Programs:   []bpf.Program{tailParseDNSResponse: parse_dns_response},
}

// bpfDebug, set by userspace before load, has the programs print what they find to the trace pipe when not 0. It is
// read-only once loaded, as C's volatile const g_bpf_debug, so the verifier skips the printing when it is 0.
//
//go:section .rodata
var bpfDebug uint8

// xdpMd is struct xdp_md, the context of an XDP program.
type xdpMd struct {
	Data, DataEnd, DataMeta, IngressIfindex, RxQueueIndex, EgressIfindex uint32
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
	PriorityVersion   uint8 // priority:4, version:4
	FlowLbl           [3]uint8
	PayloadLen        uint16
	Nexthdr, HopLimit uint8
	Saddr, Daddr      [16]byte
}

// ipv6OptHdr is struct ipv6_opt_hdr.
type ipv6OptHdr struct {
	Nexthdr, Hdrlen uint8
}

// udpHdr is struct udphdr.
type udpHdr struct {
	Source, Dest, Len, Check uint16
}

func getBit(word, offset uint8) uint8 {
	return (word >> offset) & 0x1
}

// ethHeader returns the address of the packet's Ethernet header, or 0 if the packet is too short for one.
func ethHeader(ctx *xdpMd) uintptr {
	data := uintptr(ctx.Data)
	if data+unsafe.Sizeof(ethHdr{}) > uintptr(ctx.DataEnd) {
		return 0
	}
	return data
}

// ip4Header returns the address of the packet's IPv4 header, or 0 if the packet is too short for one.
func ip4Header(ctx *xdpMd) uintptr {
	data := uintptr(ctx.Data) + unsafe.Sizeof(ethHdr{})
	if data+unsafe.Sizeof(ipHdr{}) > uintptr(ctx.DataEnd) {
		return 0
	}
	return data
}

// ip6Header returns the address of the packet's IPv6 header, or 0 if the packet is too short for one.
func ip6Header(ctx *xdpMd) uintptr {
	data := uintptr(ctx.Data) + unsafe.Sizeof(ethHdr{})
	if data+unsafe.Sizeof(ipv6Hdr{}) > uintptr(ctx.DataEnd) {
		return 0
	}
	return data
}

// udp4Header returns the address of the UDP header of an IPv4 packet, or 0 if it has none.
func udp4Header(ctx *xdpMd) uintptr {
	iph := ip4Header(ctx)
	if iph == 0 {
		return 0
	}
	ip := (*ipHdr)(unsafe.Pointer(iph))
	if ip.Protocol != ipprotoUDP {
		return 0
	}
	advance := uintptr(ip.VersionIHL&0xf) * 4 // ihl
	data := iph + advance
	if data+unsafe.Sizeof(udpHdr{}) > uintptr(ctx.DataEnd) {
		return 0
	}
	return data
}

// udp6Header returns the address of the UDP header of an IPv6 packet, after at most four extension headers, or 0 if
// it has none.
func udp6Header(ctx *xdpMd) uintptr {
	iph := ip6Header(ctx)
	if iph == 0 {
		return 0
	}
	ip := (*ipv6Hdr)(unsafe.Pointer(iph))
	if ip.PriorityVersion>>4 != 6 {
		return 0
	}
	ptr := iph + unsafe.Sizeof(ipv6Hdr{})
	currHdr := ip.Nexthdr
	for range 4 {
		if currHdr == ipprotoUDP {
			break
		}
		if ptr+unsafe.Sizeof(ipv6OptHdr{}) > uintptr(ctx.DataEnd) {
			return 0
		}
		optHdr := (*ipv6OptHdr)(unsafe.Pointer(ptr))
		switch currHdr {
		case ipprotoHopopts, ipprotoRouting, ipprotoDstopts:
			ptr += (uintptr(optHdr.Hdrlen) + 1) * 8
		case ipprotoFragment:
			ptr += 8
		default:
			return 0
		}
		currHdr = optHdr.Nexthdr
	}
	if currHdr != ipprotoUDP {
		return 0
	}
	if ptr+unsafe.Sizeof(udpHdr{}) > uintptr(ctx.DataEnd) {
		return 0
	}
	return ptr
}

// udpHeader returns the address of the UDP header of an IPv4 or IPv6 packet, or 0 if it has none.
func udpHeader(ctx *xdpMd) uintptr {
	eth := ethHeader(ctx)
	if eth == 0 {
		return 0
	}
	switch bpf.Ntohs((*ethHdr)(unsafe.Pointer(eth)).Proto) {
	case ethPIP:
		return udp4Header(ctx)
	case ethPIPv6:
		return udp6Header(ctx)
	}
	return 0
}

// validateQSection returns the size of the DNS question section at data, or 0 if it does not fit in the packet with
// a byte after it, or its name has more than 16 labels.
func validateQSection(ctx *xdpMd, data uintptr) uint32 {
	var size uint32
	// try at most 16 sections
	for range 16 {
		if data+1 > uintptr(ctx.DataEnd) {
			return 0
		}
		length := *(*uint8)(unsafe.Pointer(data))
		size++
		data++
		if length == 0 {
			size += 4 // account for QTYPE and QCLASS
			if data+4+1 <= uintptr(ctx.DataEnd) {
				return size
			}
			return 0
		}
		data += uintptr(length)
		size += uint32(length)
	}
	return 0
}

// submitDNSPacket sends the DNS message at data, to the end of the packet, to userspace through the ring buffer, in a
// record of rbRecordLen bytes. It copies the message a byte at a time, checking each against the packet's end, so
// the verifier can track each access, where bpf_xdp_load_bytes needs Linux 5.18.
func submitDNSPacket(ctx *xdpMd, data uintptr) {
	end := uintptr(ctx.DataEnd)
	dataLen := uint32(end-data) & 0xffff
	if dataLen == 0 || dataLen > rbRecordLen {
		return
	}
	buf := bpf.RingbufReserve(unsafe.Pointer(&ringBuffer), rbRecordLen, 0)
	if buf == nil {
		if bpfDebug != 0 {
			bpf.Printk("Failed to reserve %u bytes in the ring buffer\x00", rbRecordLen, 0, 0)
		}
		return
	}
	record := (*[rbRecordLen]byte)(buf)
	for i := uint32(0); i < rbRecordLen; i++ {
		if i >= dataLen {
			break
		}
		if data+uintptr(i)+1 > end {
			break
		}
		record[i] = *(*byte)(unsafe.Pointer(data + uintptr(i)))
	}
	bpf.RingbufSubmit(buf, 0)
}

// parse_dns_response checks that the UDP datagram whose offset dns_response_tracker stored looks like a DNS response,
// with valid question sections, and sends it to userspace. dns_response_tracker tail calls it.
func parse_dns_response(ctx unsafe.Pointer) int32 { //nolint:revive // the C program's name
	xdp := (*xdpMd)(ctx)
	zero := uint32(0)
	offset := dataOffStorage.Lookup(&zero)
	if offset == nil {
		return bpf.XDPPass
	}
	off := *offset
	if off >= 0x7fff {
		return bpf.XDPPass
	}
	data := uintptr(xdp.Data) + uintptr(off) + udpHdrSize
	if data+dnsHdrSize > uintptr(xdp.DataEnd) {
		return bpf.XDPPass
	}

	// Extract DNS header fields
	flags0 := *(*uint8)(unsafe.Pointer(data + 2))
	flags1 := *(*uint8)(unsafe.Pointer(data + 3))

	qr := getBit(flags0, qrOffset)
	opcode := (flags0 >> opcodeOffset) & opcodeMask
	z := (flags1 >> zOffset) & zMask
	rcode := (flags1 >> rcodeOffset) & rcodeMask
	qdcount := bpf.Ntohs(*(*uint16)(unsafe.Pointer(data + 4)))
	ancount := bpf.Ntohs(*(*uint16)(unsafe.Pointer(data + 6)))

	// heuristic check to see if this is a DNS response
	if qr != qrResponse || opcode != opQuery || z != 0 || rcode != 0 || qdcount == 0 || ancount == 0 {
		return bpf.XDPPass
	}

	if bpfDebug != 0 {
		id := bpf.Ntohs(*(*uint16)(unsafe.Pointer(data)))
		aa, tc, rd := getBit(flags0, aaOffset), getBit(flags0, tcOffset), getBit(flags0, rdOffset)
		ra := getBit(flags1, raOffset)
		bpf.Printk("Found possible DNS response: %x!\x00", uint64(id), 0, 0)
		bpf.Printk("flags[0]=%x\x00", uint64(flags0), 0, 0)
		bpf.Printk("id=%x, qr=%u, opcode=%u\x00", uint64(id), uint64(qr), uint64(opcode))
		bpf.Printk("aa=%u, tc=%u, rd=%u\x00", uint64(aa), uint64(tc), uint64(rd))
		bpf.Printk("ra=%u\x00", uint64(ra), 0, 0)
		bpf.Printk("flags[1]=%x\x00", uint64(flags1), 0, 0)
		bpf.Printk("z=%u, rcode=%u\x00", uint64(z), uint64(rcode), 0)
		bpf.Printk("qdcount=%u, ancount=%u\x00", uint64(qdcount), uint64(ancount), 0)
	}

	// Parse question sections
	var dnsPacketSize uint32
	ptr := data + dnsHeaderSize
	for i := uint8(0); i < 4 && uint16(i) < qdcount; i++ {
		qsectionSize := validateQSection(xdp, ptr)
		if qsectionSize == 0 {
			if bpfDebug != 0 {
				bpf.Printk("invalid qsection, bailing\x00", 0, 0, 0)
			}
			return bpf.XDPPass
		}
		dnsPacketSize += qsectionSize
		ptr += uintptr(qsectionSize)
	}
	if bpfDebug != 0 {
		bpf.Printk("found qsection, dns_packet_size=%u\x00", uint64(dnsPacketSize), 0, 0)
	}

	// Submit valid DNS packet to ring buffer
	submitDNSPacket(xdp, data)
	return bpf.XDPPass
}

// dns_response_tracker finds the UDP datagrams from port 53 large enough for a DNS header, stores the offset of their
// UDP header, and tail calls parse_dns_response. It passes every packet on.
//
//export dns_response_tracker
func dns_response_tracker(ctx unsafe.Pointer) int32 { //nolint:revive // the C program's name
	xdp := (*xdpMd)(ctx)
	// Get UDP header
	udp := udpHeader(xdp)
	if udp == 0 {
		return bpf.XDPPass
	}
	udph := (*udpHdr)(unsafe.Pointer(udp))

	// Check if packet is from DNS port
	if bpf.Ntohs(udph.Source) != dnsPort {
		return bpf.XDPPass
	}

	// Validate packet size
	udpLen := bpf.Ntohs(udph.Len)
	if bpfDebug != 0 {
		bpf.Printk("udp_len=%u\x00", uint64(udpLen), 0, 0)
	}
	if udpLen < udpHdrSize+dnsHdrSize {
		return bpf.XDPPass
	}
	if udp+udpHdrSize+dnsHdrSize+1 > uintptr(xdp.DataEnd) {
		return bpf.XDPPass
	}

	zero := uint32(0)
	offset := dataOffStorage.Lookup(&zero)
	if offset == nil {
		return bpf.XDPPass
	}
	*offset = uint32(udp - uintptr(xdp.Data))
	rdnsXdpProgs.TailCall(ctx, tailParseDNSResponse)
	return bpf.XDPPass
}

func main() {}
