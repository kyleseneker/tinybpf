package bpf

import "unsafe"

// Map is a BPF map whose keys are of type K and whose values are of type V. Declare a package-level variable of it in
// any package, and tinybpf emits it as a map in the object's .maps section, named after the variable, with the BTF of
// its key and value types, as a C program declares a struct with __type(key, K) and __type(value, V):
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

// ForEach calls callback with each key and value of m, as bpf_for_each_map_elem does, until it returns 1 rather than
// 0. For a per-CPU map, the values are the current CPU's. callback can be a function literal that uses the program's
// local variables. It returns how many elements it called callback with, or a negative error.
func (m *Map[K, V]) ForEach(callback func(m *Map[K, V], key *K, value *V) int64) int64 {
	//nolint:gosec // as Lookup, and the kernel calls callback with pointers to m and its key and value
	return ForEachMapElem(unsafe.Pointer(m),
		*(*func(m, key, value unsafe.Pointer) int64)(unsafe.Pointer(&callback)), 0)
}

// TimerInit initializes timer, which is in a value of m, to run on clock, such as ClockMonotonic, as bpf_timer_init
// does. It returns 0, or a negative error, such as -EBUSY for a timer that is initialized already.
func (m *Map[K, V]) TimerInit(timer *BpfTimer, clock uint64) int64 {
	return TimerInit(unsafe.Pointer(timer), unsafe.Pointer(m), clock) //nolint:gosec // as Lookup
}

// TimerSetCallback makes callback what timer, which is in a value of m, calls, with the key and value the timer is in,
// as bpf_timer_set_callback does. callback must return 0. It runs after the program returns, so it cannot use the
// program's local variables. TimerSetCallback returns 0, or a negative error.
func (m *Map[K, V]) TimerSetCallback(timer *BpfTimer, callback func(m *Map[K, V], key *K, value *V) int32) int64 {
	//nolint:gosec // as ForEach
	return TimerSetCallback(unsafe.Pointer(timer),
		*(*func(m, key, value unsafe.Pointer) int32)(unsafe.Pointer(&callback)))
}
