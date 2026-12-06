// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2020 Facebook

// Compiled by TinyGo; see bootstrap_stub.go for the standard-Go IDE placeholder.
//
// A port of bootstrap from libbpf-bootstrap (see LICENSE in this directory):
// sched_process_exec records when each process starts, and sched_process_exit
// reports how long it lived and its exit code.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	taskCommLen    = 16
	maxFilenameLen = 127
)

// event matches struct event in libbpf-bootstrap's bootstrap.h.
type event struct {
	Pid        int32
	Ppid       int32
	ExitCode   uint32
	DurationNs uint64
	Comm       [taskCommLen]byte
	Filename   [maxFilenameLen]byte
	ExitEvent  bool
}

// execStart maps a pid to the time it called exec.
var execStart = bpf.Map[uint32, uint64]{
	Type:       bpf.MapTypeHash,
	MaxEntries: 8192,
}

// rb is the ring buffer for events sent to userspace.
var rb = bpf.MapDef{
	Type:       bpf.MapTypeRingbuf,
	MaxEntries: 256 * 1024,
}

// minDurationNs is set by the loader; when non-zero, only exits of processes that lived at least this long are reported.
var minDurationNs uint64

// bpfCoreTaskStruct names the task_struct fields this program reads.
type bpfCoreTaskStruct struct {
	ExitCode   int32
	Tgid       int32
	RealParent *bpfCoreTaskStruct
}

// bpfCoreTraceEventRawSchedProcessExec names the sched_process_exec tracepoint field this program reads.
type bpfCoreTraceEventRawSchedProcessExec struct {
	__data_loc_filename uint32 //nolint:revive // kernel field name
}

// parentTgid reads task->real_parent->tgid.
func parentTgid(task *bpfCoreTaskStruct) int32 {
	var parent *bpfCoreTaskStruct
	var tgid int32
	bpf.ProbeReadKernel(unsafe.Pointer(&parent), 8, unsafe.Pointer(&task.RealParent))
	bpf.ProbeReadKernel(unsafe.Pointer(&tgid), 4, unsafe.Pointer(&parent.Tgid))
	return tgid
}

// handle_exec records the exec time and, unless a minimum duration is set, reports the exec.
//
//export handle_exec
func handle_exec(ctx unsafe.Pointer) int32 { //nolint:revive
	pid := uint32(bpf.GetCurrentPidTgid() >> 32)
	ts := bpf.KtimeGetNs()
	execStart.Update(&pid, &ts, bpf.Any)

	if minDurationNs != 0 {
		return 0
	}

	p := bpf.RingbufReserve(unsafe.Pointer(&rb), uint64(unsafe.Sizeof(event{})), 0)
	if p == nil {
		return 0
	}
	e := (*event)(p)
	task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))

	e.ExitEvent = false
	e.Pid = int32(pid)
	e.Ppid = parentTgid(task)
	bpf.GetCurrentComm(unsafe.Pointer(&e.Comm), taskCommLen)

	tp := (*bpfCoreTraceEventRawSchedProcessExec)(ctx)
	fnameOff := uintptr(tp.__data_loc_filename & 0xFFFF)
	bpf.ProbeReadKernelStr(unsafe.Pointer(&e.Filename), maxFilenameLen, unsafe.Pointer(uintptr(ctx)+fnameOff))

	bpf.RingbufSubmit(p, 0)
	return 0
}

// handle_exit reports how long an exiting process lived and its exit code.
//
//export handle_exit
func handle_exit(ctx unsafe.Pointer) int32 { //nolint:revive
	id := bpf.GetCurrentPidTgid()
	pid := uint32(id >> 32)
	tid := uint32(id)
	if pid != tid {
		return 0
	}

	var durationNs uint64
	if start := execStart.Lookup(&pid); start != nil {
		durationNs = bpf.KtimeGetNs() - *start
	} else if minDurationNs != 0 {
		return 0
	}
	execStart.Delete(&pid)

	if minDurationNs != 0 && durationNs < minDurationNs {
		return 0
	}

	p := bpf.RingbufReserve(unsafe.Pointer(&rb), uint64(unsafe.Sizeof(event{})), 0)
	if p == nil {
		return 0
	}
	e := (*event)(p)
	task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))

	e.ExitEvent = true
	e.DurationNs = durationNs
	e.Pid = int32(pid)
	e.Ppid = parentTgid(task)
	var exitCode int32
	bpf.ProbeReadKernel(unsafe.Pointer(&exitCode), 4, unsafe.Pointer(&task.ExitCode))
	e.ExitCode = uint32(exitCode>>8) & 0xff
	bpf.GetCurrentComm(unsafe.Pointer(&e.Comm), taskCommLen)

	bpf.RingbufSubmit(p, 0)
	return 0
}

func main() {}
