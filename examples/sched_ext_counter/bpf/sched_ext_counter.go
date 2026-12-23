// Compiled by TinyGo; see sched_ext_counter_stub.go for the standard-Go IDE placeholder.
//
// A sched_ext scheduler with one operation of its own: running, which counts each time a task starts running on a
// CPU and records its pid. The kernel's default operations do the scheduling.

//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// bpfCoreTaskStruct names the struct task_struct field this program reads.
type bpfCoreTaskStruct struct {
	Pid int32
}

// bpfCoreSchedExtOps is struct sched_ext_ops, a sched_ext scheduler's operations, with the members this scheduler
// sets. A function member becomes a pointer to a struct_ops program; the loader copies each member into the
// kernel's struct by name.
type bpfCoreSchedExtOps struct {
	Running func(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32
	Name    [128]byte
}

// counts is the value in stats.
type counts struct {
	Running uint64
	LastPid uint64
}

// stats holds how many times a task started running and the pid of the last one.
var stats = bpf.Map[uint32, counts]{
	Type:       bpf.MapTypeArray,
	MaxEntries: 1,
}

// countRunning is the running operation, which sched_ext calls each time a task starts running on a CPU.
func countRunning(_ unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
	key := uint32(0)
	c := stats.Lookup(&key)
	if c == nil {
		return 0
	}
	atomic.AddUint64(&c.Running, 1)
	atomic.StoreUint64(&c.LastPid, uint64(p.Pid))
	return 0
}

// countingSched is the scheduler, a struct_ops map that the command attaches.
var countingSched = bpfCoreSchedExtOps{
	Running: countRunning,
	Name:    [128]byte{'c', 'o', 'u', 'n', 't', 'i', 'n', 'g'},
}

func main() {
	// Declare countingSched a struct_ops map, as SEC(".struct_ops.link") does in C.
	bpf.StructOps(unsafe.Pointer(&countingSched))
}
