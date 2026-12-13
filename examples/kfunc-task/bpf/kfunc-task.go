// Compiled by TinyGo; see kfunc-task_stub.go for the standard-Go IDE placeholder.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// events is a ring buffer for sending task-lookup results to userspace.
var events = bpf.MapDef{
	Type:       bpf.MapTypeRingbuf,
	MaxEntries: 1 << 24,
}

type taskEvent struct {
	Pid   uint32
	Found uint32
}

// bpfCoreTaskStruct is the kernel's struct task_struct, which the program only points to.
type bpfCoreTaskStruct struct{}

// Kfuncs, declared without a body: bpfKfunc plus the kfunc name in camel case, such as
// bpfKfuncBpfTaskFromPid for bpf_task_from_pid, with the types of the kernel's, which the loader
// resolves against kernel BTF.
//
// bpf_task_from_pid returns a referenced task_struct pointer for the given
// PID, or NULL if no task is found. The verifier requires the returned
// reference to be released via bpf_task_release before the program exits.
// Available since kernel 6.1.
func bpfKfuncBpfTaskFromPid(pid int32) *bpfCoreTaskStruct
func bpfKfuncBpfTaskRelease(task *bpfCoreTaskStruct)

// trace_openat2 fires on every file open, looks up the calling task via a
// kfunc, and emits the PID and lookup result to userspace.
//
//export trace_openat2
func trace_openat2(ctx unsafe.Pointer) int32 { //nolint:revive
	pid := int32(bpf.GetCurrentPidTgid() >> 32)

	var ev taskEvent
	ev.Pid = uint32(pid)

	task := bpfKfuncBpfTaskFromPid(pid)
	if task != nil {
		ev.Found = 1
		bpfKfuncBpfTaskRelease(task)
	}

	_ = bpf.RingbufOutput(unsafe.Pointer(&events), unsafe.Pointer(&ev), uint64(unsafe.Sizeof(ev)), 0)
	return 0
}

func main() {}
