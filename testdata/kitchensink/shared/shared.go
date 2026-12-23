// A map, a variable, and a kfunc that the kitchen-sink program imports, as C programs include them from a shared header.

//go:build tinygo

package shared

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// Hits counts the programs' runs; the object names it Hits, after the variable.
var Hits = bpf.Map[uint32, uint64]{Type: bpf.MapTypeArray, MaxEntries: 1}

// MaxWeight is the largest weight iter_task adds; the object names it shared_MaxWeight.
var MaxWeight uint32 = 100

// bpfCoreTaskStruct is struct task_struct, which the package only points to.
type bpfCoreTaskStruct struct{}

func bpfKfuncBpfTaskRelease(task *bpfCoreTaskStruct)

// TaskRelease releases task, a task bpf_task_from_pid acquired.
func TaskRelease(task unsafe.Pointer) {
	bpfKfuncBpfTaskRelease((*bpfCoreTaskStruct)(task))
}
