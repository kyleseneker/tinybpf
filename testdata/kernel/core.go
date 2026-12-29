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

// bpfCoreTaskStruct___signal is struct task_struct, with its signal.
type bpfCoreTaskStruct___signal struct {
	Signal *bpfCoreSignalStruct
}

// bpfCoreSignalStruct is struct signal_struct, with its limits.
type bpfCoreSignalStruct struct {
	Rlim [16]bpfCoreRlimit
}

// bpfCoreRlimit is struct rlimit, with the second of its two fields.
type bpfCoreRlimit struct {
	RlimMax uint64
}

// bpfCoreTaskStruct___unnamed is struct task_struct, with a signal whose limits are of a type with no name.
type bpfCoreTaskStruct___unnamed struct {
	Signal *bpfCoreSignalStruct___unnamed
}

// bpfCoreSignalStruct___unnamed is struct signal_struct, with its limits.
type bpfCoreSignalStruct___unnamed struct {
	Rlim [16]struct{ RlimMax uint64 }
}

// bpfCorePtpSysOffsetExtended is struct ptp_sys_offset_extended, with the times of its samples.
type bpfCorePtpSysOffsetExtended struct {
	Ts [25][3]bpfCorePtpClockTime
}

// bpfCorePtpClockTime is struct ptp_clock_time, without the seconds.
type bpfCorePtpClockTime struct {
	Nsec uint32
}

// bpfCoreTaskStruct___comm is struct task_struct, with its name.
type bpfCoreTaskStruct___comm struct {
	Comm [16]byte
}

//go:extern init_task
var initTask byte

//go:extern LINUX_KERNEL_VERSION
var kernelVersion uint32

//go:extern CONFIG_BPF_SYSCALL
var hasBPF bool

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

// core_element reads a field of an element of an array of structs, of which it declares a part.
//
//export core_element
func core_element(unsafe.Pointer) int32 {
	task := (*bpfCoreTaskStruct___signal)(bpf.GetCurrentTaskBtf())
	result = uint32(task.Signal.Rlim[7].RlimMax)
	return 0
}

// core_element_at is core_element at an index that is no constant.
//
//export core_element_at
func core_element_at(unsafe.Pointer) int32 {
	task := (*bpfCoreTaskStruct___signal)(bpf.GetCurrentTaskBtf())
	limit := &task.Signal.Rlim[k%16]
	result = uint32(bpf.CoreRead(&limit.RlimMax))
	return 0
}

// core_element_offset is core_element_at at the field's offset in the struct the array is in.
//
//export core_element_offset
func core_element_offset(unsafe.Pointer) int32 {
	signal := (*bpfCoreTaskStruct___signal)(bpf.GetCurrentTaskBtf()).Signal
	var limit uint64
	bpf.ProbeReadKernel(unsafe.Pointer(&limit), 8,
		unsafe.Add(unsafe.Pointer(signal), bpf.CoreFieldOffset(unsafe.Pointer(&signal.Rlim[k%16].RlimMax))))
	result = uint32(limit)
	return 0
}

// core_element_row asks for the offsets of two elements of an array of arrays, one at constant indexes.
//
//export core_element_row
func core_element_row(ctx unsafe.Pointer) int32 {
	samples := (*bpfCorePtpSysOffsetExtended)(ctx)
	result = bpf.CoreFieldOffset(unsafe.Pointer(&samples.Ts[k%25][n%3].Nsec))<<16 |
		bpf.CoreFieldOffset(unsafe.Pointer(&samples.Ts[24][2].Nsec))
	return 0
}

// core_element_unnamed is core_element of an array whose structs have no name.
//
//export core_element_unnamed
func core_element_unnamed(unsafe.Pointer) int32 {
	task := (*bpfCoreTaskStruct___unnamed)(bpf.GetCurrentTaskBtf())
	result = uint32(task.Signal.Rlim[7].RlimMax)
	return 0
}

// core_symbol reads a field of a kernel symbol, the first task, whose address it hides from the compiler.
//
//export core_symbol
func core_symbol(unsafe.Pointer) int32 {
	task := bpf.BarrierVar((*bpfCoreTaskStruct___comm)(unsafe.Pointer(&initTask)))
	name := bpf.CoreRead(&task.Comm)
	result = uint32(name[0]) | uint32(name[1])<<8 | uint32(name[2])<<16 | uint32(name[3])<<24
	return 0
}

// kernel_config reads the kernel's version and its configuration, which has BPF, as it runs this.
//
//export kernel_config
func kernel_config(unsafe.Pointer) int32 {
	if hasBPF {
		result = kernelVersion
	}
	return 0
}
