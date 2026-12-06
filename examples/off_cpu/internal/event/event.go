// Package event decodes what the off_cpu BPF programs record: samples of long waits, and the keys of the totals of
// shorter ones.
package event

import (
	"encoding/binary"
	"fmt"
	"time"
)

// perfContextUser marks the start of the user frames in a perf callchain, as PERF_CONTEXT_USER.
const perfContextUser = 0xfffffffffffffe00

// Sample is a wait off_cpu_dump sends: the task's ids, how long it was off the CPU, its user stack, and its cgroup id.
type Sample struct {
	Tgid, Pid uint32
	OffCPU    time.Duration
	Stack     []uint64
	CgroupID  uint64
}

// DecodeSample decodes a sample's raw perf data: the ids, the time off the CPU, a callchain of its length, the
// PERF_CONTEXT_USER marker, and the user frames, then the cgroup id.
func DecodeSample(raw []byte) (Sample, error) {
	words := make([]uint64, len(raw)/8)
	for i := range words {
		words[i] = binary.NativeEndian.Uint64(raw[i*8:])
	}
	if len(words) < 5 {
		return Sample{}, fmt.Errorf("sample of %d bytes is too short", len(raw))
	}
	nr := words[2]
	if nr < 1 || nr > uint64(len(words)-4) { //nolint:gosec // len(words) is at least 5
		return Sample{}, fmt.Errorf("callchain of %d entries in a sample of %d words", nr, len(words))
	}
	if words[3] != perfContextUser {
		return Sample{}, fmt.Errorf("callchain starts with %#x, not PERF_CONTEXT_USER", words[3])
	}
	return Sample{
		Tgid:     uint32(words[0] >> 32),
		Pid:      uint32(words[0]),        //nolint:gosec // the pid is the low 32 bits
		OffCPU:   time.Duration(words[1]), //nolint:gosec // nanoseconds off the CPU, far below 2^63
		Stack:    words[4 : 3+nr],
		CgroupID: words[3+nr],
	}, nil
}

// Key matches struct offcpu_key: the task, the stack it left the CPU from, and the state it left in.
type Key struct {
	Pid      uint32
	Tgid     uint32
	StackID  uint32
	State    uint32
	CgroupID uint64
}

// StateName returns the letter ps gives a task state: S for interruptible, D for uninterruptible.
func StateName(state uint32) string {
	switch state {
	case 1:
		return "S"
	case 2:
		return "D"
	}
	return fmt.Sprintf("%#x", state)
}

// Frames returns how many frames a stack from the stacks map has: those before the first zero.
func Frames(stack []uint64) int {
	for i, ip := range stack {
		if ip == 0 {
			return i
		}
	}
	return len(stack)
}
