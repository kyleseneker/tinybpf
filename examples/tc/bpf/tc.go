// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2022 Hengqi Chen

// Compiled by TinyGo; see tc_stub.go for the standard-Go IDE placeholder.
//
// A port of tc from libbpf-bootstrap (see LICENSE in this directory): a TC
// ingress program prints the total length and TTL of each IPv4 packet to the
// kernel trace pipe.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const ethPIP = 0x0800 // ETH_P_IP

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

// tc_ingress prints the total length and TTL of each IPv4 packet, after checking both headers lie within the packet.
//
//export tc_ingress
func tc_ingress(skb *bpf.SkBuff) int32 { //nolint:revive
	data, dataEnd := uintptr(skb.Data), uintptr(skb.DataEnd)

	if skb.Protocol != uint32(bpf.Htons(ethPIP)) {
		return bpf.TCActOK
	}
	l3 := data + unsafe.Sizeof(ethHdr{})
	if l3 > dataEnd {
		return bpf.TCActOK
	}
	if l3+unsafe.Sizeof(ipHdr{}) > dataEnd {
		return bpf.TCActOK
	}
	ip := (*ipHdr)(unsafe.Pointer(l3))
	bpf.Printk("Got IP packet: tot_len: %d, ttl: %d\x00", uint64(bpf.Ntohs(ip.TotLen)), uint64(ip.TTL), 0)
	return bpf.TCActOK
}

func main() {}
