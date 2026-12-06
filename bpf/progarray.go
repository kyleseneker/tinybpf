package bpf

import "unsafe"

// ProgArray is a program array, the map TailCall jumps through. Declare a package-level variable of it in package
// main, and tinybpf emits it as a BPF_MAP_TYPE_PROG_ARRAY map, named after the variable, that holds the programs in
// Programs once loaded, as a C program declares a struct with __array(values, int(void *)) and initializes values:
//
//	var jumpTable = bpf.ProgArray{MaxEntries: 2, Programs: []bpf.Program{tailParse: parse_packet}}
//
// Each function in Programs becomes a program, named after the function, whose section, such as xdp, comes from the
// build config, as an exported function's does. It is not marked //export, as Go cannot use an exported function as
// a value.
type ProgArray struct {
	MaxEntries uint32
	Pinning    uint32    // PinByName pins the map in the BPF filesystem under its name
	Programs   []Program // the program at each index once loaded; nil leaves an index empty
}

// Program is a BPF program as a ProgArray holds it: a function that takes the program's context.
type Program func(ctx unsafe.Pointer) int32

// TailCall jumps to the program at index in p, as bpf_tail_call does, with ctx, the context of the program calling
// it. It returns only when it cannot jump, as when p has no program at index, with a negative error.
func (p *ProgArray) TailCall(ctx unsafe.Pointer, index uint32) int64 {
	return TailCall(ctx, unsafe.Pointer(p), index) //nolint:gosec // the helper takes the map by address
}
