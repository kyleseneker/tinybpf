// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2022 Google

// Compiled by TinyGo; see off_cpu_stub.go for the standard-Go IDE placeholder.
//
// A port of off_cpu from perf (see LICENSE in this directory): sched_switch
// stamps each task as it leaves the CPU, in task-local storage, and when the
// task runs again adds the time it was off the CPU to a map keyed by task,
// state, and user stack, or sends long waits to userspace as samples.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	pfKthread = 0x00200000 // task->flags: a kernel thread

	taskInterruptible   = 0x0001 // task->state
	taskUninterruptible = 0x0002

	cloneThread = 0x10000 // clone flags: a new thread

	maxStacks    = 32
	maxEntries   = 102400
	maxCPUs      = 4096
	maxOffcpuLen = 37

	// maxSubsys bounds the index into css_set's subsys, whose length, CGROUP_SUBSYS_COUNT, the kernel's configuration
	// sets; the kernel lists fewer than 20 subsystems.
	maxSubsys = 32

	perfContextUser = 0xfffffffffffffe00 // PERF_CONTEXT_USER, (__u64)-512
)

// stack matches struct __stack.
type stack struct {
	Array [maxStacks]uint64
}

// tstampData matches struct tstamp_data: when a task left the CPU, in what state, and from which stack.
type tstampData struct {
	StackID   uint32
	State     uint32
	Timestamp uint64
	Stack     stack
}

// offcpuKey matches struct offcpu_key.
type offcpuKey struct {
	Pid      uint32
	Tgid     uint32
	StackID  uint32
	State    uint32
	CgroupID uint64
}

// offcpuData matches struct offcpu_data, a sample sent to userspace.
type offcpuData struct {
	Array [maxOffcpuLen]uint64
}

// stacks holds the user stacks tasks left the CPU from.
var stacks = bpf.MapDef{
	Type:       bpf.MapTypeStackTrace,
	KeySize:    4,
	ValueSize:  maxStacks * 8,
	MaxEntries: maxEntries,
}

// offcpuOutput sends samples of long waits to userspace.
var offcpuOutput = bpf.MapDef{
	Type:       bpf.MapTypePerfEventArray,
	KeySize:    4,
	ValueSize:  4,
	MaxEntries: maxCPUs,
}

// offcpuPayload is the per-CPU buffer a sample is built in.
var offcpuPayload = bpf.MapDef{
	Type:       bpf.MapTypePerCPUArray,
	KeySize:    4,
	ValueSize:  uint32(unsafe.Sizeof(offcpuData{})),
	MaxEntries: 1,
}

// tstamp stores, for each task, when it last left the CPU.
var tstamp = bpf.Map[int32, tstampData]{
	Type:     bpf.MapTypeTaskStorage,
	MapFlags: bpf.FNoPrealloc,
}

// offCPU sums the time off the CPU by task, state, and stack.
var offCPU = bpf.MapDef{
	Type:       bpf.MapTypeHash,
	KeySize:    uint32(unsafe.Sizeof(offcpuKey{})),
	ValueSize:  8,
	MaxEntries: maxEntries,
}

// cpuFilter, taskFilter, and cgroupFilter hold the CPUs, tasks, and cgroups to record, when hasCPU, hasTask, or
// hasCgroup is set.
var (
	cpuFilter = bpf.MapDef{
		Type:       bpf.MapTypeHash,
		KeySize:    4,
		ValueSize:  1,
		MaxEntries: 1,
	}
	taskFilter = bpf.MapDef{
		Type:       bpf.MapTypeHash,
		KeySize:    4,
		ValueSize:  1,
		MaxEntries: 1,
	}
	cgroupFilter = bpf.MapDef{
		Type:       bpf.MapTypeHash,
		KeySize:    8,
		ValueSize:  1,
		MaxEntries: 1,
	}
)

// bpfCoreTaskStruct___new is task_struct since Linux 5.14, which renamed state to __state.
type bpfCoreTaskStruct___new struct { //nolint:revive // CO-RE flavor name
	__state int64 //nolint:revive // kernel field name
}

// bpfCoreTaskStruct___old is task_struct before Linux 5.14.
type bpfCoreTaskStruct___old struct { //nolint:revive // CO-RE flavor name
	State int64
}

// bpfCoreTaskStruct names the task_struct fields this program reads.
type bpfCoreTaskStruct struct {
	Flags   uint32
	Pid     int32
	Tgid    int32
	Cgroups *bpfCoreCssSet
}

// bpfCoreCssSet names the css_set fields this program reads.
type bpfCoreCssSet struct {
	Subsys  [maxSubsys]*bpfCoreCgroupSubsysState
	DflCgrp *bpfCoreCgroup
}

// bpfCoreCgroupSubsysState names the cgroup_subsys_state field this program reads.
type bpfCoreCgroupSubsysState struct {
	Cgroup *bpfCoreCgroup
}

// bpfCoreCgroupSubsysID is enum cgroup_subsys_id, the indexes of css_set's subsys, which the kernel's configuration
// sets.
type bpfCoreCgroupSubsysID int32

// bpfCoreCgroup names the cgroup field this program reads.
type bpfCoreCgroup struct {
	Kn *bpfCoreKernfsNode
}

// bpfCoreKernfsNode names the kernfs_node field this program reads.
type bpfCoreKernfsNode struct {
	ID uint64
}

// enabled is set by userspace to start recording.
var enabled int32

// hasCPU, hasTask, hasCgroup, usesTgid, hasPrevState, needsCgroup, and usesCgroupV1 are set by the loader before
// load, read-only once loaded, as C's const volatile options, so the verifier knows their values.
//
//go:section .rodata
var hasCPU int32

//go:section .rodata
var hasTask int32

//go:section .rodata
var hasCgroup int32

//go:section .rodata
var usesTgid int32

//go:section .rodata
var hasPrevState bool

//go:section .rodata
var needsCgroup bool

//go:section .rodata
var usesCgroupV1 bool

// perfSubsysID is the perf_event controller's index in css_set's subsys, found on first use.
var perfSubsysID int32 = -1

// offcpuThreshNs is the time off the CPU from which a wait is sent to userspace as a sample.
var offcpuThreshNs uint64

// getTaskState reads task->__state, or task->state on kernels before it was renamed.
func getTaskState(t *bpfCoreTaskStruct) int32 {
	tNew := (*bpfCoreTaskStruct___new)(unsafe.Pointer(t))
	var state int64
	if bpf.CoreFieldExists(unsafe.Pointer(&tNew.__state)) != 0 {
		bpf.ProbeReadKernel(unsafe.Pointer(&state), 8, unsafe.Pointer(&tNew.__state))
		return int32(state)
	}
	tOld := (*bpfCoreTaskStruct___old)(unsafe.Pointer(t))
	bpf.ProbeReadKernel(unsafe.Pointer(&state), 8, unsafe.Pointer(&tOld.State))
	return int32(state)
}

// getCgroupID returns the id of the task's cgroup: its cgroup v2 cgroup, task->cgroups->dfl_cgrp->kn->id, or with
// usesCgroupV1 its cgroup in the perf_event controller's v1 hierarchy,
// task->cgroups->subsys[perf_event_cgrp_id]->cgroup->kn->id.
func getCgroupID(t *bpfCoreTaskStruct) uint64 {
	var cgroups *bpfCoreCssSet
	var cgrp *bpfCoreCgroup
	var kn *bpfCoreKernfsNode
	var id uint64
	bpf.ProbeReadKernel(unsafe.Pointer(&cgroups), 8, unsafe.Pointer(&t.Cgroups))
	if usesCgroupV1 {
		if perfSubsysID == -1 {
			perfSubsysID = int32(bpf.CoreEnumValue[bpfCoreCgroupSubsysID]("perf_event_cgrp_id"))
		}
		var css *bpfCoreCgroupSubsysState
		bpf.ProbeReadKernel(unsafe.Pointer(&css), 8, unsafe.Pointer(&cgroups.Subsys[perfSubsysID]))
		bpf.ProbeReadKernel(unsafe.Pointer(&cgrp), 8, unsafe.Pointer(&css.Cgroup))
	} else {
		bpf.ProbeReadKernel(unsafe.Pointer(&cgrp), 8, unsafe.Pointer(&cgroups.DflCgrp))
	}
	bpf.ProbeReadKernel(unsafe.Pointer(&kn), 8, unsafe.Pointer(&cgrp.Kn))
	bpf.ProbeReadKernel(unsafe.Pointer(&id), 8, unsafe.Pointer(&kn.ID))
	return id
}

// canRecord reports whether a task leaving the CPU in state is one to record.
func canRecord(t *bpfCoreTaskStruct, state int32) bool {
	// kernel threads have no user stack
	if t.Flags&pfKthread != 0 {
		return false
	}

	if state != taskInterruptible && state != taskUninterruptible {
		return false
	}

	if hasCPU != 0 {
		cpu := bpf.GetSmpProcessorID()
		if bpf.MapLookupElem(unsafe.Pointer(&cpuFilter), unsafe.Pointer(&cpu)) == nil {
			return false
		}
	}

	if hasTask != 0 {
		var pid uint32
		if usesTgid != 0 {
			pid = uint32(t.Tgid)
		} else {
			pid = uint32(t.Pid)
		}
		if bpf.MapLookupElem(unsafe.Pointer(&taskFilter), unsafe.Pointer(&pid)) == nil {
			return false
		}
	}

	if hasCgroup != 0 {
		cgrpID := getCgroupID(t)
		if bpf.MapLookupElem(unsafe.Pointer(&cgroupFilter), unsafe.Pointer(&cgrpID)) == nil {
			return false
		}
	}

	return true
}

// copyStack copies a stack's frames into a sample from index n+2 and returns how many it copied.
func copyStack(from *stack, to *offcpuData, n int) int {
	length := 0
	for i := 0; i < maxStacks && from.Array[i] != 0; i, length = i+1, length+1 {
		to.Array[n+2+i] = from.Array[i]
	}
	return length
}

// offCPUDump sends a long wait to userspace as a sample of the task's ids, the time off the CPU, its user stack
// as a perf callchain, and its cgroup id.
func offCPUDump(ctx unsafe.Pointer, data *offcpuData, key *offcpuKey, stk *stack, delta uint64) int64 {
	n := 0
	data.Array[n] = uint64(key.Tgid)<<32 | uint64(key.Pid)
	n++
	data.Array[n] = delta
	n++

	// data.Array[n] is the callchain's length, set below
	data.Array[n+1] = perfContextUser
	data.Array[n+2] = 0
	length := copyStack(stk, data, n)

	data.Array[n] = uint64(length + 1)
	n += length + 2

	data.Array[n] = key.CgroupID
	n++

	return bpf.PerfEventOutput(ctx, unsafe.Pointer(&offcpuOutput), bpf.FCurrentCPU, unsafe.Pointer(data), uint64(n*8))
}

// offCPUStat stamps prev as it leaves the CPU and, if next has a stamp, records how long next was off it.
func offCPUStat(ctx unsafe.Pointer, prev, next *bpfCoreTaskStruct, state int32) int32 {
	ts := bpf.KtimeGetNs()

	if canRecord(prev, state) {
		stackID := uint32(bpf.GetStackid(ctx, unsafe.Pointer(&stacks), bpf.FFastStackCmp|bpf.FUserStack))

		if pelem := tstamp.TaskStorageGet(unsafe.Pointer(prev), nil, bpf.LocalStorageGetFCreate); pelem != nil {
			pelem.Timestamp = ts
			pelem.State = uint32(state)
			pelem.StackID = stackID

			// keep the stack in the task's storage too, to send with a sample without a lookup in stacks
			if stackID > 0 {
				bpf.GetStack(ctx, unsafe.Pointer(&pelem.Stack), maxStacks*8, bpf.FUserStack)
			}
		}
	}

	pelem := tstamp.TaskStorageGet(unsafe.Pointer(next), nil, 0)
	if pelem == nil || pelem.Timestamp == 0 {
		return 0
	}

	key := offcpuKey{
		Pid:     uint32(next.Pid),
		Tgid:    uint32(next.Tgid),
		StackID: pelem.StackID,
		State:   pelem.State,
	}
	if needsCgroup {
		key.CgroupID = getCgroupID(next)
	}
	delta := ts - pelem.Timestamp

	if delta >= offcpuThreshNs {
		zero := uint32(0)
		data := (*offcpuData)(bpf.MapLookupElem(unsafe.Pointer(&offcpuPayload), unsafe.Pointer(&zero)))
		if data != nil {
			offCPUDump(ctx, data, &key, &pelem.Stack, delta)
		}
	} else {
		total := (*uint64)(bpf.MapLookupElem(unsafe.Pointer(&offCPU), unsafe.Pointer(&key)))
		if total != nil {
			*total += delta
		} else {
			bpf.MapUpdateElem(unsafe.Pointer(&offCPU), unsafe.Pointer(&key), unsafe.Pointer(&delta), bpf.Any)
		}
	}

	// keep the stamp from being used again
	pelem.Timestamp = 0
	return 0
}

// on_newtask adds a new process to taskFilter when its parent is in it, so that filtering by process follows forks.
//
//export on_newtask
func on_newtask(ctx unsafe.Pointer) int32 { //nolint:revive
	if usesTgid == 0 {
		return 0
	}

	task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))
	var pid uint32
	bpf.ProbeReadKernel(unsafe.Pointer(&pid), 4, unsafe.Pointer(&task.Tgid))
	if bpf.MapLookupElem(unsafe.Pointer(&taskFilter), unsafe.Pointer(&pid)) == nil {
		return 0
	}

	task = *(**bpfCoreTaskStruct)(ctx)
	cloneFlags := *(*uint64)(unsafe.Add(ctx, 8))

	pid = uint32(task.Tgid)
	if cloneFlags&cloneThread == 0 {
		val := uint8(1)
		bpf.MapUpdateElem(unsafe.Pointer(&taskFilter), unsafe.Pointer(&pid), unsafe.Pointer(&val), bpf.NoExist)
	}
	return 0
}

// on_switch records the task leaving the CPU and the one taking it.
//
//export on_switch
func on_switch(ctx unsafe.Pointer) int32 { //nolint:revive
	if enabled == 0 {
		return 0
	}

	prev := *(**bpfCoreTaskStruct)(unsafe.Add(ctx, 8))
	next := *(**bpfCoreTaskStruct)(unsafe.Add(ctx, 16))

	var prevState int32
	if hasPrevState {
		prevState = int32(*(*uint64)(unsafe.Add(ctx, 24)))
	} else {
		prevState = getTaskState(prev)
	}

	return offCPUStat(ctx, prev, next, prevState&0xff)
}

func main() {}
