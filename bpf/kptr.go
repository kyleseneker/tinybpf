package bpf

import "unsafe"

// Kptr is a pointer in a map value to an object of the kernel's, such as a task, which the map keeps a reference to, as
// C declares a struct task_struct __kptr *task field. T is the object's bpfCore type. The value's map must be a Map,
// whose BTF the kernel reads to find the pointer. It needs Linux 6.4.
type Kptr[T any] struct {
	ptr *T
}

// Xchg puts ptr in k and returns what k held, as bpf_kptr_xchg does. The program must own a reference to ptr, such as
// one from bpf_task_from_pid, which passes to the map, and it owns the one that Xchg returns, which it must release
// unless it is nil. With a nil ptr, it takes the object out of the map.
func (k *Kptr[T]) Xchg(ptr *T) *T {
	return (*T)(KptrXchg(unsafe.Pointer(&k.ptr), unsafe.Pointer(ptr))) //nolint:gosec // the helper takes the field by address
}

// Load returns what k holds, or nil if it holds nothing, without a reference to it: another program can release the
// object. Call it, and use the object, between the kfuncs bpf_rcu_read_lock and bpf_rcu_read_unlock.
func (k *Kptr[T]) Load() *T {
	return k.ptr
}
