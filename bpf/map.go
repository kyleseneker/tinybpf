package bpf

import "unsafe"

// Map is a BPF map whose keys are of type K and whose values are of type V. Declare a package-level variable of it in
// package main, and tinybpf emits it as a map in the object's .maps section, named after the variable, with the BTF
// of its key and value types, as a C program declares a struct with __type(key, K) and __type(value, V):
//
//	var counts = bpf.Map[uint32, stats]{Type: bpf.MapTypeHash, MaxEntries: 1024}
//
// The key and value sizes come from the types. Kernel features that need a map's key and value types, such as local
// storage maps and a bpf_spin_lock in a value, need a Map; for a map without them, such as a ring buffer, use MapDef.
type Map[K, V any] struct {
	Type       uint32 // a MapType constant
	MaxEntries uint32
	MapFlags   uint32
	Pinning    uint32 // PinByName pins the map in the BPF filesystem under its name

	// key and value give the map's BTF its key and value types, as __type's pointer members do; they hold nothing.
	key   *K
	value *V
}

// Lookup returns a pointer to key's value in m, or nil if m has no value for key, as bpf_map_lookup_elem does.
func (m *Map[K, V]) Lookup(key *K) *V {
	return (*V)(MapLookupElem(unsafe.Pointer(m), unsafe.Pointer(key))) //nolint:gosec // helpers take maps and keys by address
}

// Update sets key's value in m to value, as bpf_map_update_elem does, with flags such as Any, NoExist, or Exist. It
// returns 0, or a negative error.
func (m *Map[K, V]) Update(key *K, value *V, flags uint64) int64 {
	return MapUpdateElem(unsafe.Pointer(m), unsafe.Pointer(key), unsafe.Pointer(value), flags) //nolint:gosec // as Lookup
}

// Delete removes key and its value from m, as bpf_map_delete_elem does. It returns 0, or a negative error.
func (m *Map[K, V]) Delete(key *K) int64 {
	return MapDeleteElem(unsafe.Pointer(m), unsafe.Pointer(key)) //nolint:gosec // as Lookup
}

// TaskStorageGet returns a pointer to task's value in m, a task storage map, as bpf_task_storage_get does. With
// LocalStorageGetFCreate in flags, it first creates task's value, a copy of init or zero if init is nil, if task has
// none. task is a struct task_struct pointer the verifier knows, such as GetCurrentTaskBtf's result.
func (m *Map[K, V]) TaskStorageGet(task unsafe.Pointer, init *V, flags uint64) *V {
	return (*V)(TaskStorageGet(unsafe.Pointer(m), task, unsafe.Pointer(init), flags)) //nolint:gosec // as Lookup
}
