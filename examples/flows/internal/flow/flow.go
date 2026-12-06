// SPDX-License-Identifier: Apache-2.0
// Copyright The OpenTelemetry Authors
//
// Changed from the original: adapted from OBI's pkg/internal/netolly/ebpf (see LICENSE in this directory).

// Package flow reads what the flows BPF programs record: the flows they aggregate in a hash map, which is read and
// emptied with each value copied under its spin lock, and the flows they send through a ring buffer when they cannot
// insert them.
package flow

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
)

// batchLen is how many flows one batch of LookupAndDelete reads.
const batchLen = 256

// ID matches flow_id, the attributes that identify a flow. An IPv4 address is stored as an IPv4-mapped IPv6 address.
type ID struct {
	SrcIP             [16]byte
	DstIP             [16]byte
	IfIndex           uint32
	EthProtocol       uint16
	SrcPort           uint16
	DstPort           uint16
	TransportProtocol uint8
	_                 [1]uint8
}

// Src returns the flow's source address, IPv4 for an IPv4-mapped one, and port.
func (id ID) Src() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16(id.SrcIP).Unmap(), id.SrcPort)
}

// Dst returns the flow's destination address, IPv4 for an IPv4-mapped one, and port.
func (id ID) Dst() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16(id.DstIP).Unmap(), id.DstPort)
}

// Protocol returns the name of the flow's transport protocol, or its number.
func (id ID) Protocol() string {
	switch id.TransportProtocol {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	}
	return strconv.Itoa(int(id.TransportProtocol))
}

// Metrics matches flow_metrics: a flow's bytes and packets, the times of its first and last packets, the TCP flags
// seen, its direction and initiator, and the errno that sent it through the ring buffer.
type Metrics struct {
	Bytes           uint64
	StartMonoTimeNs uint64
	EndMonoTimeNs   uint64
	Packets         uint32
	Flags           uint16
	IfaceDirection  uint8
	Initiator       uint8
	Errno           uint8
	_               [3]uint8
	Lock            uint32 // struct bpf_spin_lock, zero in a copy the kernel makes
}

// Add accumulates src into m, as OBI's NetFlowMetrics.Accumulate does: the bytes, packets, and flags of both, the
// earlier start with the direction and initiator of its packet, and the later end. A zero time is unset.
func (m *Metrics) Add(src *Metrics) {
	if m.StartMonoTimeNs == 0 || m.StartMonoTimeNs > src.StartMonoTimeNs {
		m.StartMonoTimeNs = src.StartMonoTimeNs
		// Only the first packet has the right direction and initiator.
		m.IfaceDirection = src.IfaceDirection
		m.Initiator = src.Initiator
	}
	if m.EndMonoTimeNs == 0 || m.EndMonoTimeNs < src.EndMonoTimeNs {
		m.EndMonoTimeNs = src.EndMonoTimeNs
	}
	m.Bytes += src.Bytes
	m.Packets += src.Packets
	m.Flags |= src.Flags
}

// Direction returns "ingress" or "egress", or "-" when the programs could not tell.
func (m *Metrics) Direction() string {
	switch m.IfaceDirection {
	case 0:
		return "ingress"
	case 1:
		return "egress"
	}
	return "-"
}

// InitiatedBy returns "src" or "dst" for the endpoint that initiated the flow's connection, or "-" when the programs
// could not tell.
func (m *Metrics) InitiatedBy() string {
	switch m.Initiator {
	case 1:
		return "src"
	case 2:
		return "dst"
	}
	return "-"
}

// flagNames names the bits of Metrics.Flags.
var flagNames = []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "SYN_ACK", "FIN_ACK", "RST_ACK"}

// FlagNames returns the names of the TCP flags seen, joined by "|", or "-" for none.
func (m *Metrics) FlagNames() string {
	var names []string
	for i, name := range flagNames {
		if m.Flags&(1<<i) != 0 {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "-"
	}
	return strings.Join(names, "|")
}

// Record matches flow_record, a flow sent through the ring buffer.
type Record struct {
	Metrics Metrics
	ID      ID
	_       [4]uint8
}

// DecodeRecord decodes a flow_record from the ring buffer.
func DecodeRecord(raw []byte) (Record, error) {
	var r Record
	err := binary.Read(bytes.NewReader(raw), binary.NativeEndian, &r)
	return r, err
}

// PacketCount matches packet_count: the packets seen, those that reached neither map, and those whose flow another
// CPU inserted first.
type PacketCount struct {
	Total      uint64
	Ignored    uint64
	Collisions uint64
}

// SumPacketCounts returns the packet counts in m, a flowPacketStats map, summed over the CPUs.
func SumPacketCounts(m *ebpf.Map) (PacketCount, error) {
	var perCPU []PacketCount
	if err := m.Lookup(uint32(0), &perCPU); err != nil {
		return PacketCount{}, err
	}
	var sum PacketCount
	for _, c := range perCPU {
		sum.Total += c.Total
		sum.Ignored += c.Ignored
		sum.Collisions += c.Collisions
	}
	return sum, nil
}

// Merge adds a flow's metrics to flows.
func Merge(flows map[ID]*Metrics, id ID, m *Metrics) {
	if f, ok := flows[id]; ok {
		f.Add(m)
		return
	}
	c := *m
	flows[id] = &c
}

// LookupAndDelete merges every flow in m, an aggregatedFlows map, into flows and removes it from m, as OBI's batch
// reader does: each batch copies its values under their spin locks, with BPF_F_LOCK, and deletes them. A packet the
// programs add to a flow between its copy and its deletion is lost.
func LookupAndDelete(m *ebpf.Map, flows map[ID]*Metrics) error {
	keys := make([]ID, batchLen)
	values := make([]Metrics, batchLen)
	opts := &ebpf.BatchOptions{ElemFlags: uint64(ebpf.LookupLock)}
	var cursor ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookupAndDelete(&cursor, keys, values, opts)
		for i := range n {
			Merge(flows, keys[i], &values[i])
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
