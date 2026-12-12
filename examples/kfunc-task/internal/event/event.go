// Package event decodes the events that kfunc-task's program sends.
package event

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Size is the byte length of an event, taskEvent in bpf/kfunc-task.go.
const Size = 8

// Event is taskEvent, as the BPF program writes it: the pid that opened a file, and whether bpf_task_from_pid found
// its task.
type Event struct {
	PID   uint32
	Found uint32
}

// Decode parses a ring buffer sample into an Event.
func Decode(raw []byte) (Event, error) {
	var e Event
	if len(raw) < Size || binary.Read(bytes.NewReader(raw), binary.NativeEndian, &e) != nil {
		return Event{}, fmt.Errorf("short ring buffer sample: got=%d want>=%d", len(raw), Size)
	}
	return e, nil
}
