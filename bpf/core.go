//go:build tinygo

package bpf

// CoreTypeExists returns 1 if the kernel the program is loaded on has the type T is named after, such as struct
// task_struct for bpfCoreTaskStruct, or 0 if it does not, as libbpf's bpf_core_type_exists does. T must be a bpfCore
// struct; the loader resolves the result from the kernel's BTF.
func CoreTypeExists[T any]() int32 { return coreTypeInfo(0) }

// coreTypeInfo is the CO-RE relocation of kind flag (0 for the type's existence) for the type argument of the generic
// function that calls it; tinybpf replaces each call with it.
func coreTypeInfo(flag int64) int32
