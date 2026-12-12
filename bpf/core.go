//go:build tinygo

package bpf

import "unsafe"

// CoreFieldExists returns 1 if the kernel the program is loaded on has the field field addresses, or 0 if it does not,
// as libbpf's bpf_core_field_exists does. field must be the address of a field of a bpfCore struct read through a
// typed pointer variable, such as unsafe.Pointer(&task.Tgid); the loader resolves the result from the kernel's BTF.
func CoreFieldExists(field unsafe.Pointer) int32

// CoreFieldSize returns the size in bytes of the field field addresses in the kernel the program is loaded on, as
// libbpf's bpf_core_field_size does. field is as CoreFieldExists takes it.
func CoreFieldSize(field unsafe.Pointer) uint32

// CoreFieldOffset returns the offset in bytes of the field field addresses in its struct in the kernel the program is
// loaded on, as libbpf's bpf_core_field_offset does. field is as CoreFieldExists takes it.
func CoreFieldOffset(field unsafe.Pointer) uint32

// CoreTypeExists returns 1 if the kernel the program is loaded on has the type T is named after, such as struct
// task_struct for bpfCoreTaskStruct, or 0 if it does not, as libbpf's bpf_core_type_exists does. T must be a bpfCore
// struct; the loader resolves the result from the kernel's BTF.
func CoreTypeExists[T any]() int32 { return coreTypeInfo(0) }

// CoreTypeSize returns the size in bytes of the type T is named after in the kernel the program is loaded on, as
// libbpf's bpf_core_type_size does. T is as CoreTypeExists takes it.
func CoreTypeSize[T any]() uint32 { return uint32(coreTypeInfo(1)) }

// CoreEnumValue returns the value that the kernel the program is loaded on gives name, an enumerator of the enum T is
// named after, such as enum cgroup_subsys_id for bpfCoreCgroupSubsysID, as libbpf's bpf_core_enum_value does. T must
// be a bpfCore type, such as type bpfCoreCgroupSubsysID int32, and name a constant string; the loader resolves the
// result from the kernel's BTF.
func CoreEnumValue[T any](name string) int64 { return coreEnumValue(name) }

// CoreEnumValueExists returns 1 if the kernel the program is loaded on has name, an enumerator of the enum T is named
// after, or 0 if it does not, as libbpf's bpf_core_enum_value_exists does. T and name are as CoreEnumValue takes them.
func CoreEnumValueExists[T any](name string) int64 { return coreEnumValue(name) }

// coreEnumValue stands for a CO-RE enum check, whose call tinybpf replaces with the relocation; it is left only if
// the check is used other than by a call, which tinybpf reports.
func coreEnumValue(name string) int64

// coreTypeInfo is the CO-RE relocation of kind flag (0 for the type's existence, 1 for its size) for the type argument
// of the generic function that calls it; tinybpf replaces each call with it.
func coreTypeInfo(flag int64) int32
