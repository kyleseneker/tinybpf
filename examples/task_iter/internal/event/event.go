// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2023 Meta

// Package event reads the records that task_iter's program writes.
package event

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// maxStackLen is MAX_STACK_LEN in task_iter.h, the most addresses of a kernel stack in a record.
const maxStackLen = 127

// Size is the byte length of a record.
const Size = 32 + 8*maxStackLen

// record is struct task_info in task_iter.h, as the BPF program writes it.
type record struct {
	PID       int32
	TID       int32
	State     uint32
	Comm      [16]byte
	KstackLen int32
	Kstack    [maxStackLen]uint64
}

// Task is a task the program wrote.
type Task struct {
	PID, TID    int32
	State       uint32
	Comm        string
	KernelStack []uint64 // the addresses of the functions its kernel stack returns to
	StackErr    int32    // why it has no kernel stack: a negative error number, or 0
}

// Read reads the next task from r. It returns io.EOF after the last one.
func Read(r io.Reader) (Task, error) {
	var raw record
	if err := binary.Read(r, binary.NativeEndian, &raw); err != nil {
		if err == io.EOF { //nolint:errorlint // binary.Read returns it as it is
			return Task{}, err
		}
		return Task{}, fmt.Errorf("read a task: %w", err)
	}
	t := Task{PID: raw.PID, TID: raw.TID, State: raw.State}
	comm, _, _ := bytes.Cut(raw.Comm[:], []byte{0})
	t.Comm = string(comm)
	if n := raw.KstackLen; n > 0 {
		t.KernelStack = raw.Kstack[:min(n, maxStackLen)]
	} else {
		t.StackErr = n
	}
	return t, nil
}

// String describes t as the C version prints it.
func (t Task) String() string {
	if len(t.KernelStack) == 0 {
		return fmt.Sprintf("Error getting kernel stack for task. Task Info. Pid: %d. Process Name: %s. Kernel Stack Error: %d. State: %s",
			t.PID, t.Comm, t.StackErr, stateName(t.State))
	}
	return fmt.Sprintf("Task Info. Pid: %d. Process Name: %s. Kernel Stack Len: %d. State: %s",
		t.PID, t.Comm, len(t.KernelStack), stateName(t.State))
}

// stateNames names the most common task states, from include/linux/sched.h.
var stateNames = map[uint32]string{
	0x0000: "RUNNING",
	0x0001: "INTERRUPTIBLE",
	0x0002: "UNINTERRUPTIBLE",
	0x0200: "WAKING",
	0x0400: "NOLOAD",
	0x0402: "IDLE",
	0x0800: "NEW",
}

// taskFreezable is TASK_FREEZABLE, which since Linux 6.1 most sleeping tasks have beside their state.
const taskFreezable = 0x2000

// stateName returns the name of a task's state.
func stateName(state uint32) string {
	if name, ok := stateNames[state&^taskFreezable]; ok {
		return name
	}
	return "<unknown>"
}
