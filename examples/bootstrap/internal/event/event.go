// Package event decodes bootstrap records emitted by the BPF program.
package event

import (
	"bytes"
	"fmt"
	"unsafe"

	"github.com/kyleseneker/tinybpf/examples/bootstrap/internal/bootstrap"
)

// Size is the byte length of an event record, bootstrap.Event, which the BPF program writes.
const Size = int(unsafe.Sizeof(bootstrap.Event{}))

// Event is a bootstrap.Event, with its command and file name as strings.
type Event struct {
	Pid        int32
	Ppid       int32
	ExitCode   uint32
	DurationNs uint64
	Comm       string
	Filename   string
	ExitEvent  bool
}

// Decode parses a ring buffer record into an Event. The record is a bootstrap.Event, as the BPF program lays it out,
// which the compiler lays out the same here.
func Decode(raw []byte) (Event, error) {
	if len(raw) < Size {
		return Event{}, fmt.Errorf("short ring buffer record: got=%d want>=%d", len(raw), Size)
	}
	var r bootstrap.Event
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&r)), Size), raw) //nolint:gosec // raw holds a bootstrap.Event's bytes
	return Event{
		Pid:        r.Pid,
		Ppid:       r.Ppid,
		ExitCode:   r.ExitCode,
		DurationNs: r.DurationNs,
		Comm:       cString(r.Comm[:]),
		Filename:   cString(r.Filename[:]),
		ExitEvent:  r.ExitEvent,
	}, nil
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}
