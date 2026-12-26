// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2022 Jacky Yin

// Compiled by TinyGo; see sockfilter_stub.go for the standard-Go IDE placeholder.
//
// A port of sockfilter from libbpf-bootstrap (see LICENSE in this directory):
// a socket filter on a raw packet socket sends the addresses, ports, and
// protocol of each unfragmented IPv4 packet to userspace through a ring
// buffer.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	ethHLen    = 14     // ETH_HLEN
	ethPIP     = 0x0800 // ETH_P_IP
	ipMF       = 0x2000 // IP_MF
	ipOffset   = 0x1fff // IP_OFFSET
	ipProtoGRE = 47     // IPPROTO_GRE

	// Offsets in struct iphdr.
	ipFragOff  = 6
	ipProtocol = 9
	ipSaddr    = 12
	ipDaddr    = 16
)

// soEvent matches struct so_event in libbpf-bootstrap's sockfilter.h.
type soEvent struct {
	SrcAddr uint32
	DstAddr uint32
	Ports   [2]uint16
	IPProto uint32
	PktType uint32
	Ifindex uint32
}

// rb is the ring buffer for packet events sent to userspace.
var rb = bpf.MapDef{
	Type:       bpf.MapTypeRingbuf,
	MaxEntries: 256 * 1024,
}

// ipIsFragment reports whether the IPv4 header at nhoff is a fragment.
func ipIsFragment(skb unsafe.Pointer, nhoff uint32) bool {
	var fragOff uint16
	bpf.SkbLoadBytes(skb, nhoff+ipFragOff, unsafe.Pointer(&fragOff), 2)
	return bpf.Ntohs(fragOff)&(ipMF|ipOffset) != 0
}

// socket_handler sends each unfragmented IPv4 packet's addresses, ports, and protocol to userspace, and keeps the
// whole packet for the socket.
//
//export socket_handler
func socket_handler(skb *bpf.SkBuff) int32 { //nolint:revive
	ctx := unsafe.Pointer(skb)
	const nhoff = ethHLen

	var proto uint16
	bpf.SkbLoadBytes(ctx, 12, unsafe.Pointer(&proto), 2)
	if bpf.Ntohs(proto) != ethPIP {
		return 0
	}
	if ipIsFragment(ctx, nhoff) {
		return 0
	}

	p := bpf.RingbufReserve(unsafe.Pointer(&rb), uint64(unsafe.Sizeof(soEvent{})), 0)
	if p == nil {
		return 0
	}
	e := (*soEvent)(p)
	// A ring buffer record is not zeroed, so every field is written.
	var ipProto uint8
	bpf.SkbLoadBytes(ctx, nhoff+ipProtocol, unsafe.Pointer(&ipProto), 1)
	e.IPProto = uint32(ipProto)
	e.SrcAddr, e.DstAddr = 0, 0
	if ipProto != ipProtoGRE {
		bpf.SkbLoadBytes(ctx, nhoff+ipSaddr, unsafe.Pointer(&e.SrcAddr), 4)
		bpf.SkbLoadBytes(ctx, nhoff+ipDaddr, unsafe.Pointer(&e.DstAddr), 4)
	}
	var verlen uint8
	bpf.SkbLoadBytes(ctx, nhoff, unsafe.Pointer(&verlen), 1)
	e.Ports = [2]uint16{}
	bpf.SkbLoadBytes(ctx, nhoff+uint32(verlen&0xf)<<2, unsafe.Pointer(&e.Ports), 4)
	e.PktType = skb.PktType
	e.Ifindex = skb.Ifindex

	bpf.RingbufSubmit(p, 0)
	return int32(skb.Len)
}

func main() {}
