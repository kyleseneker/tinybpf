// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023 Meta

// Compiled by TinyGo; see task_iter_stub.go for the standard-Go IDE placeholder.
//
// A port of task_iter from libbpf-bootstrap (see LICENSE in this directory): an iterator program that the kernel runs
// for each task writes the task's ids, state, name, and kernel stack to the file user space reads.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	taskCommLen = 16
	maxStackLen = 127
)

// taskInfo matches struct task_info, what the program writes for each task.
type taskInfo struct {
	Pid       int32
	Tid       int32
	State     uint32
	Comm      [taskCommLen]byte
	KstackLen int32
	Kstack    [maxStackLen]uint64
}

// taskInfoBuf is the per-CPU buffer a record is built in, which is larger than the stack.
var taskInfoBuf = bpf.Map[uint32, taskInfo]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}

// pidFilter is the process whose tasks to write, or 0 for every task. The loader sets it.
var pidFilter int32

// bpfCoreBpfIter__task is struct bpf_iter__task, the context of a program that iterates over tasks.
type bpfCoreBpfIter__task struct { //nolint:revive // the kernel's name has the underscores
	Meta *bpfCoreBpfIterMeta
	Task *bpfCoreTaskStruct
}

// bpfCoreBpfIterMeta names the struct bpf_iter_meta field the program reads: the file user space reads.
type bpfCoreBpfIterMeta struct {
	Seq unsafe.Pointer
}

// bpfCoreTaskStruct names the struct task_struct fields the program reads.
type bpfCoreTaskStruct struct {
	Pid  int32
	Tgid int32
	Comm [taskCommLen]byte
}

// bpfCoreTaskStruct___post514 is struct task_struct since Linux 5.14, which renamed state to __state.
type bpfCoreTaskStruct___post514 struct { //nolint:revive // CO-RE flavor name
	__state uint32
}

// bpfCoreTaskStruct___pre514 is struct task_struct before Linux 5.14.
type bpfCoreTaskStruct___pre514 struct { //nolint:revive // CO-RE flavor name
	State int64
}

// getTaskState returns the state of task, from the field the kernel has.
func getTaskState(task *bpfCoreTaskStruct) uint32 {
	pre514 := (*bpfCoreTaskStruct___pre514)(unsafe.Pointer(task))
	if bpf.CoreFieldExists(unsafe.Pointer(&pre514.State)) != 0 {
		return uint32(pre514.State)
	}
	return (*bpfCoreTaskStruct___post514)(unsafe.Pointer(task)).__state
}

// get_tasks writes a record for each task.
//
//export get_tasks
func get_tasks(ctx *bpfCoreBpfIter__task) int32 { //nolint:revive
	seq := ctx.Meta.Seq
	task := ctx.Task
	if task == nil { // the call after the last task
		return 0
	}
	if pidFilter != 0 && task.Tgid != pidFilter {
		return 0
	}

	zero := uint32(0)
	t := taskInfoBuf.Lookup(&zero)
	if t == nil {
		return 0
	}

	t.Pid = task.Tgid
	t.Tid = task.Pid
	t.State = getTaskState(task)

	bpf.ProbeReadKernelStr(unsafe.Pointer(&t.Comm), taskCommLen, unsafe.Pointer(&task.Comm))

	res := bpf.GetTaskStack(unsafe.Pointer(task), unsafe.Pointer(&t.Kstack), uint32(unsafe.Sizeof(t.Kstack)), 0)
	if res > 0 {
		res = int64(uint64(res) / 8)
	}
	t.KstackLen = int32(res)

	bpf.SeqWrite(seq, unsafe.Pointer(t), uint32(unsafe.Sizeof(*t)))
	return 0
}

func main() {}
