// Package event decodes bindsnoop records emitted by the BPF program.
package event

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Size is the byte length of struct bind_event, as the BPF program writes it.
const Size = 64

// The protocols bindsnoop names, as include/uapi/linux/in.h numbers them.
const (
	ipprotoTCP = 6
	ipprotoUDP = 17
)

// opts names the bits of Bind.Opts, lowest first: IP_FREEBIND, IP_TRANSPARENT, IP_BIND_ADDRESS_NO_PORT, SO_REUSEADDR,
// and SO_REUSEPORT.
const opts = "FTNRr"

// Bind mirrors struct bind_event in bindsnoop.h.
type Bind struct {
	Addr       [16]byte
	TsUs       uint64
	Pid        uint32
	BoundDevIf uint32
	Ret        int32
	Port       uint16
	Proto      uint16
	Opts       uint8
	Ver        uint8
	Task       [16]byte
}

// Decode parses a perf record holding one struct bind_event.
func Decode(raw []byte) (Bind, error) {
	var b Bind
	if len(raw) < Size || binary.Read(bytes.NewReader(raw), binary.NativeEndian, &b) != nil {
		return Bind{}, fmt.Errorf("short perf record: got=%d want>=%d", len(raw), Size)
	}
	return b, nil
}

// Comm returns the name of the task that bound the socket.
func (b Bind) Comm() string {
	if i := bytes.IndexByte(b.Task[:], 0); i >= 0 {
		return string(b.Task[:i])
	}
	return string(b.Task[:])
}

// ProtoName returns the socket's protocol as bindsnoop prints it: TCP, UDP, or UNK.
func (b Bind) ProtoName() string {
	switch b.Proto {
	case ipprotoTCP:
		return "TCP"
	case ipprotoUDP:
		return "UDP"
	}
	return "UNK"
}

// OptsString returns the socket's options as bindsnoop prints them: a letter of opts for each that is set, and a dot
// for each that is not.
func (b Bind) OptsString() string {
	s := []byte(opts)
	for i := range s {
		if b.Opts&(1<<i) == 0 {
			s[i] = '.'
		}
	}
	return string(s)
}

// AddrString returns the address the socket is bound to: an IPv4 address for a bind of version 4, and an IPv6
// address otherwise.
func (b Bind) AddrString() string {
	if b.Ver == 4 {
		return netip.AddrFrom4([4]byte(b.Addr[:4])).String()
	}
	return netip.AddrFrom16(b.Addr).String()
}
