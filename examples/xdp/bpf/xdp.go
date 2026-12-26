// SPDX-License-Identifier: MIT
// Copyright (c) 2017 Nathan Sweet
// Copyright (c) 2018, 2019 Cloudflare
// Copyright (c) 2019 Authors of Cilium

// Compiled by TinyGo; see xdp_stub.go for the standard-Go IDE placeholder.
//
// A port of xdp from cilium/ebpf's examples (see LICENSE in this directory): an XDP program counts the packets from
// each IPv4 source address in an LRU hash map.

//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	maxMapEntries = 16
	ethPIP        = 0x0800 // ETH_P_IP
)

// xdpStatsMap is an LRU hash map from IPv4 source address to packet count.
var xdpStatsMap = bpf.Map[uint32, uint32]{ // source IPv4 address to packet count
	Type:       bpf.MapTypeLRUHash,
	MaxEntries: maxMapEntries,
}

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

// parseIPSrcAddr returns the packet's IPv4 source address in network byte order, and false if it has no IPv4 header.
func parseIPSrcAddr(ctx *xdpMd) (uint32, bool) {
	data, dataEnd := uintptr(ctx.Data), uintptr(ctx.DataEnd)

	// First, parse the ethernet header.
	l3 := data + unsafe.Sizeof(ethHdr{})
	if l3 > dataEnd {
		return 0, false
	}
	eth := (*ethHdr)(unsafe.Pointer(data))
	if eth.Proto != bpf.Htons(ethPIP) {
		// The protocol is not IPv4, so we can't parse an IPv4 source address.
		return 0, false
	}

	// Then parse the IP header.
	if l3+unsafe.Sizeof(ipHdr{}) > dataEnd {
		return 0, false
	}
	ip := (*ipHdr)(unsafe.Pointer(l3))
	return ip.Saddr, true
}

// countPacket adds a packet to the count of those from the address ip.
func countPacket(ip uint32) {
	pktCount := xdpStatsMap.Lookup(&ip)
	if pktCount == nil {
		// No entry in the map for this IP address yet, so set the initial value to 1.
		initPktCount := uint32(1)
		if xdpStatsMap.Update(&ip, &initPktCount, bpf.NoExist) == 0 {
			return
		}
		// Another CPU added the entry first, so count the packet there, unless the map evicted it since.
		pktCount = xdpStatsMap.Lookup(&ip)
		if pktCount == nil {
			return
		}
	}
	// Entry already exists for this IP address, so increment it atomically.
	atomic.AddUint32(pktCount, 1)
}

// xdp_prog_func counts the packet by its IPv4 source address, and passes every packet on.
//
//export xdp_prog_func
func xdp_prog_func(ctx unsafe.Pointer) int32 { //nolint:revive
	ip, ok := parseIPSrcAddr((*xdpMd)(ctx))
	if !ok {
		// Not an IPv4 packet, so don't count it.
		return bpf.XDPPass
	}

	countPacket(ip)

	// Try changing this to bpf.XDPDrop and see what happens!
	return bpf.XDPPass
}

func main() {}
