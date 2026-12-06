package bpf

import "unsafe"

// MapOfMaps is an array or hash of maps whose keys are of type K and whose values are maps of type I, a Map or a
// MapDef. Declare a package-level variable of it in package main, and tinybpf emits it as a
// BPF_MAP_TYPE_ARRAY_OF_MAPS or BPF_MAP_TYPE_HASH_OF_MAPS map, named after the variable, that holds the maps in Values
// once loaded, as a C program declares a struct with __array(values, struct inner) and initializes values:
//
//	var perCPU = bpf.Map[uint32, uint64]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}
//	var counters = bpf.MapOfMaps[uint32, bpf.Map[uint32, uint64]]{
//		Type: bpf.MapTypeArrayOfMaps, MaxEntries: 4, Values: []*bpf.Map[uint32, uint64]{0: &perCPU},
//	}
//
// The kernel creates the map with Inner as the template of the maps it holds, which the loader can replace with other
// maps of the same type, key and value sizes, and flags. Loaders put each map in Values at its index, so a hash of
// maps with Values needs a 4-byte key, such as uint32.
type MapOfMaps[K, I any] struct {
	Type       uint32 // MapTypeArrayOfMaps or MapTypeHashOfMaps
	MaxEntries uint32
	MapFlags   uint32
	Pinning    uint32 // PinByName pins the map in the BPF filesystem under its name
	Inner      I      // the definition of the maps it holds, or zero for that of the first map in Values
	Values     []*I   // the map at each index once loaded; nil leaves an index empty

	// key gives the map's BTF its key type, as Map's key does; it holds nothing.
	key *K
}

// Lookup returns the map at key in m, or nil if m has none, as bpf_map_lookup_elem does. A program can only look up
// the maps a map of maps holds; the loader updates and deletes them.
func (m *MapOfMaps[K, I]) Lookup(key *K) *I {
	return (*I)(MapLookupElem(unsafe.Pointer(m), unsafe.Pointer(key))) //nolint:gosec // as Map's Lookup
}
