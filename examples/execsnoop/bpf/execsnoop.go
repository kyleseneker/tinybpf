// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2020 Slava Bacherikov and the BCC authors

// Compiled by TinyGo; see execsnoop_stub.go for the standard-Go IDE placeholder.
//
// A port of execsnoop from BCC's libbpf-tools (see LICENSE in this directory):
// the sys_enter_execve tracepoint collects the filename and argv into a per-pid
// map entry, and sys_exit_execve adds the return value and comm and emits the event.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	taskCommLen    = 16
	argSize        = 128
	totalMaxArgs   = 60
	defaultMaxArgs = 20
	fullMaxArgsArr = totalMaxArgs * argSize
	lastArg        = fullMaxArgsArr - argSize

	invalidUID = 0xFFFFFFFF
)

// event matches struct event in libbpf-tools' execsnoop.h.
type event struct {
	Pid       int32
	Ppid      int32
	UID       uint32
	Retval    int32
	ArgsCount int32
	ArgsSize  uint32
	Comm      [taskCommLen]byte
	Args      [fullMaxArgsArr]byte
}

// execs holds the in-progress event for each pid between execve entry and exit.
var execs = bpf.Map[uint32, event]{
	Type:       bpf.MapTypeHash,
	MaxEntries: 10240,
}

// events is a perf event array for sending completed events to userspace.
var events = bpf.MapDef{
	Type:      bpf.MapTypePerfEventArray,
	KeySize:   4,
	ValueSize: 4,
}

// targUID, ignoreFailed, and maxArgs are filters the loader sets before load, read-only once loaded, as C's const
// volatile options, so the verifier knows their values.
//
//go:section .rodata
var targUID uint32 = invalidUID

//go:section .rodata
var ignoreFailed uint32 = 1

//go:section .rodata
var maxArgs uint32 = defaultMaxArgs

// emptyEvent is the zero value used to create each map entry, read-only, as C's static const empty_event.
//
//go:section .rodata
var emptyEvent event

// bpfCoreTaskStruct names the task_struct fields this program reads.
type bpfCoreTaskStruct struct {
	Tgid       int32
	RealParent *bpfCoreTaskStruct
}

// sysEnterExecve matches the sys_enter_execve tracepoint format.
type sysEnterExecve struct {
	_        [16]byte
	Filename uint64
	Argv     uint64
}

// sysExitExecve matches the sys_exit_execve tracepoint format.
type sysExitExecve struct {
	_   [16]byte
	Ret int64
}

// execve_enter records the filename and argv of a starting execve.
//
//export execve_enter
func execve_enter(ctx unsafe.Pointer) int32 { //nolint:revive
	args := (*sysEnterExecve)(ctx)
	uid := uint32(bpf.GetCurrentUIDGID())
	if targUID != invalidUID && targUID != uid {
		return 0
	}
	id := bpf.GetCurrentPidTgid()
	pid := uint32(id)
	if execs.Update(&pid, &emptyEvent, bpf.NoExist) != 0 {
		return 0
	}
	e := execs.Lookup(&pid)
	if e == nil {
		return 0
	}
	e.Pid = int32(id >> 32)
	e.UID = uid

	task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))
	var parent *bpfCoreTaskStruct
	bpf.ProbeReadKernel(unsafe.Pointer(&parent), 8, unsafe.Pointer(&task.RealParent))
	bpf.ProbeReadKernel(unsafe.Pointer(&e.Ppid), 4, unsafe.Pointer(&parent.Tgid))

	ret := bpf.ProbeReadUserStr(unsafe.Pointer(&e.Args[0]), argSize, unsafe.Pointer(uintptr(args.Filename)))
	if ret < 0 {
		return 0
	}
	if ret <= argSize {
		e.ArgsSize += uint32(ret)
	} else {
		e.Args[0] = 0
		e.ArgsSize++
	}
	e.ArgsCount++

	argv := uintptr(args.Argv)
	var argp uintptr
	for i := uintptr(1); i < totalMaxArgs && i < uintptr(maxArgs); i++ {
		bpf.ProbeReadUser(unsafe.Pointer(&argp), 8, unsafe.Pointer(argv+i*8))
		if argp == 0 {
			return 0
		}
		if e.ArgsSize > lastArg {
			return 0
		}
		ret = bpf.ProbeReadUserStr(unsafe.Pointer(&e.Args[e.ArgsSize]), argSize, unsafe.Pointer(argp))
		if ret < 0 {
			return 0
		}
		e.ArgsCount++
		e.ArgsSize += uint32(ret)
	}
	// One more read tells userspace whether argv was truncated.
	bpf.ProbeReadUser(unsafe.Pointer(&argp), 8, unsafe.Pointer(argv+uintptr(maxArgs)*8))
	if argp == 0 {
		return 0
	}
	e.ArgsCount++
	return 0
}

// execve_exit adds the return value and comm to the pending event and emits it.
//
//export execve_exit
func execve_exit(ctx unsafe.Pointer) int32 { //nolint:revive
	args := (*sysExitExecve)(ctx)
	uid := uint32(bpf.GetCurrentUIDGID())
	if targUID != invalidUID && targUID != uid {
		return 0
	}
	pid := uint32(bpf.GetCurrentPidTgid())
	e := execs.Lookup(&pid)
	if e == nil {
		return 0
	}
	ret := int32(args.Ret)
	if ignoreFailed == 0 || ret >= 0 {
		e.Retval = ret
		bpf.GetCurrentComm(unsafe.Pointer(&e.Comm), taskCommLen)
		size := uint64(unsafe.Offsetof(e.Args)) + uint64(e.ArgsSize)
		if size <= uint64(unsafe.Sizeof(*e)) {
			bpf.PerfEventOutput(ctx, unsafe.Pointer(&events), bpf.FCurrentCPU, unsafe.Pointer(e), size)
		}
	}
	execs.Delete(&pid)
	return 0
}

func main() {}
