// Package event decodes the records the traceparent BPF programs send.
package event

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
)

// Size is the byte length of a record, requestTrace in the BPF program.
const Size = 84

// Request is the trace context of an HTTP/1 request a process received, as requestTrace in the BPF program lays it out.
type Request struct {
	SAddr, DAddr [16]byte // the process's address and its peer's, IPv4 ones as IPv4-mapped IPv6 addresses
	SPort, DPort uint16
	Pid          uint32
	TraceID      [16]byte
	ParentID     [8]byte
	Flags        uint8
	Comm         [16]byte
	_            [3]byte
}

// Decode parses a ring buffer record holding one request.
func Decode(raw []byte) (Request, error) {
	var r Request
	if len(raw) != Size {
		return r, fmt.Errorf("record is %d bytes, want %d", len(raw), Size)
	}
	_, err := binary.Decode(raw, binary.LittleEndian, &r)
	return r, err
}

// Local returns the address and port the process received the request on.
func (r Request) Local() netip.AddrPort { return addrPort(r.SAddr, r.SPort) }

// Peer returns the address and port the request came from.
func (r Request) Peer() netip.AddrPort { return addrPort(r.DAddr, r.DPort) }

// addrPort returns addr, unmapped if it is an IPv4-mapped IPv6 address, and port.
func addrPort(addr [16]byte, port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16(addr).Unmap(), port)
}

// CommString returns the name of the thread that received the request.
func (r Request) CommString() string {
	comm, _, _ := bytes.Cut(r.Comm[:], []byte{0})
	return string(comm)
}

// Traceparent returns the trace context as the value of a traceparent header of version 00.
func (r Request) Traceparent() string {
	return fmt.Sprintf("00-%s-%s-%02x", hex.EncodeToString(r.TraceID[:]), hex.EncodeToString(r.ParentID[:]), r.Flags)
}
