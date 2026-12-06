package bpf

import "unsafe"

// BpfSpinLock is struct bpf_spin_lock: a lock in a map value that serializes the programs updating the value, as C
// declares a struct bpf_spin_lock field. The value's map must be a Map, whose BTF the kernel reads to find the lock.
// A value holds at most one, and while a program holds it, it can call no helpers and no functions but Unlock.
type BpfSpinLock struct {
	val uint32
}

// Lock takes l, as bpf_spin_lock does.
func (l *BpfSpinLock) Lock() {
	SpinLock(unsafe.Pointer(l)) //nolint:gosec // the helper takes the lock by address
}

// Unlock releases l, as bpf_spin_unlock does.
func (l *BpfSpinLock) Unlock() {
	SpinUnlock(unsafe.Pointer(l)) //nolint:gosec // as Lock
}
