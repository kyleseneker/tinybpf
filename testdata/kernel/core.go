// The programs that read kernel structs, whose fields are at offsets the loader looks up.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// bpfCoreTaskStruct___prio is struct task_struct, with another field in the place of bpfCoreTaskStruct's.
type bpfCoreTaskStruct___prio struct {
	StaticPrio int32
}

// bpfCoreTaskStruct___padded is struct task_struct, with a member of no size.
type bpfCoreTaskStruct___padded struct {
	Tgid int32
	_    [0]uint64
}

// count is a struct of the program's own, with the fields of bpfCoreTaskStruct___padded.
type count struct {
	N int32
	_ [0]uint64
}

// bpfCoreBpfMapType is enum bpf_map_type.
type bpfCoreBpfMapType uint32

// bpfCoreBpfMap___typed is struct bpf_map, with its type.
type bpfCoreBpfMap___typed struct {
	MapType bpfCoreBpfMapType
}

var (
	reads      count
	numbersMap unsafe.Pointer
)

// core_two_views reads two fields of a task, through structs that have one field each.
//
//export core_two_views
func core_two_views(unsafe.Pointer) int32 {
	task := bpf.GetCurrentTaskBtf()
	result = uint32((*bpfCoreTaskStruct)(task).Tgid)<<8 | uint32((*bpfCoreTaskStruct___prio)(task).StaticPrio)
	return 0
}

// core_no_size reads a field of a struct that has a member of no size.
//
//export core_no_size
func core_no_size(unsafe.Pointer) int32 {
	reads.N++
	task := (*bpfCoreTaskStruct___padded)(bpf.GetCurrentTaskBtf())
	result = uint32(task.Tgid)
	return 0
}

// core_enum reads an enum of a struct that no variable points to.
//
//export core_enum
func core_enum(unsafe.Pointer) int32 {
	numbersMap = unsafe.Pointer(&numbers)
	var m unsafe.Pointer // read back, since the verifier allows no arithmetic on a map's address
	bpf.ProbeReadKernel(unsafe.Pointer(&m), 8, unsafe.Pointer(&numbersMap))
	result = uint32(bpf.CoreRead(&(*bpfCoreBpfMap___typed)(m).MapType))
	return 0
}
