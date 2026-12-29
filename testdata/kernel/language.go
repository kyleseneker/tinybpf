// The programs that run a function of shared each, which the test runs too.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/testdata/kernel/shared"
)

// in, out, k, and n are what a program gives its function, and result is what that returns.
var (
	in, out shared.Record
	k, n    uint32
	result  uint32
)

// run runs f, which is inlined, as it is a constant.
func run(f func(in, out *shared.Record, k, n uint32) uint32) int32 {
	result = f(&in, &out, k, n)
	return 0
}

//export array_index
func array_index(unsafe.Pointer) int32 { return run(shared.ArrayIndex) }

//export array_small_index
func array_small_index(unsafe.Pointer) int32 { return run(shared.ArraySmallIndex) }

//export array_checked
func array_checked(unsafe.Pointer) int32 { return run(shared.ArrayChecked) }

//export array_digits
func array_digits(unsafe.Pointer) int32 { return run(shared.ArrayDigits) }

//export array_odd
func array_odd(unsafe.Pointer) int32 { return run(shared.ArrayOdd) }

//export array_grid
func array_grid(unsafe.Pointer) int32 { return run(shared.ArrayGrid) }

//export array_field
func array_field(unsafe.Pointer) int32 { return run(shared.ArrayField) }

//export array_words
func array_words(unsafe.Pointer) int32 { return run(shared.ArrayWords) }

//export index_remainder
func index_remainder(unsafe.Pointer) int32 { return run(shared.IndexRemainder) }

//export index_signed
func index_signed(unsafe.Pointer) int32 { return run(shared.IndexSigned) }

//export index_digits
func index_digits(unsafe.Pointer) int32 { return run(shared.IndexDigits) }

//export index_quotient
func index_quotient(unsafe.Pointer) int32 { return run(shared.IndexQuotient) }

//export index_bits
func index_bits(unsafe.Pointer) int32 { return run(shared.IndexBits) }

//export index_from_end
func index_from_end(unsafe.Pointer) int32 { return run(shared.IndexFromEnd) }

//export index_narrow
func index_narrow(unsafe.Pointer) int32 { return run(shared.IndexNarrow) }

//export length_remainder
func length_remainder(unsafe.Pointer) int32 { return run(shared.LengthRemainder) }

//export copy_length
func copy_length(unsafe.Pointer) int32 { return run(shared.CopyLength) }

//export copy_rest
func copy_rest(unsafe.Pointer) int32 { return run(shared.CopyRest) }

//export copy_line
func copy_line(unsafe.Pointer) int32 { return run(shared.CopyLine) }

//export copy_overlap
func copy_overlap(unsafe.Pointer) int32 { return run(shared.CopyOverlap) }

//export copy_within
func copy_within(unsafe.Pointer) int32 { return run(shared.CopyWithin) }

//export copy_elements
func copy_elements(unsafe.Pointer) int32 { return run(shared.CopyElements) }

//export copy_string
func copy_string(unsafe.Pointer) int32 { return run(shared.CopyString) }

//export copy_array
func copy_array(unsafe.Pointer) int32 { return run(shared.CopyArray) }

//export copy_large
func copy_large(unsafe.Pointer) int32 { return run(shared.CopyLarge) }

//export clear_length
func clear_length(unsafe.Pointer) int32 { return run(shared.ClearLength) }

//export fill_large
func fill_large(unsafe.Pointer) int32 { return run(shared.FillLarge) }

//export fill_length
func fill_length(unsafe.Pointer) int32 { return run(shared.FillLength) }

//export fill_local
func fill_local(unsafe.Pointer) int32 { return run(shared.FillLocal) }

//export loop_fill
func loop_fill(unsafe.Pointer) int32 { return run(shared.LoopFill) }

//export compare_arrays
func compare_arrays(unsafe.Pointer) int32 { return run(shared.CompareArrays) }

//export compare_before
func compare_before(unsafe.Pointer) int32 { return run(shared.CompareBefore) }

//export compare_constant
func compare_constant(unsafe.Pointer) int32 { return run(shared.CompareConstant) }

//export compare_structs
func compare_structs(unsafe.Pointer) int32 { return run(shared.CompareStructs) }

//export string_switch
func string_switch(unsafe.Pointer) int32 { return run(shared.StringSwitch) }

//export string_prefix
func string_prefix(unsafe.Pointer) int32 { return run(shared.StringPrefix) }

//export string_length
func string_length(unsafe.Pointer) int32 { return run(shared.StringLength) }

//export string_kept
func string_kept(unsafe.Pointer) int32 { return run(shared.StringKept) }

//export bound_min
func bound_min(unsafe.Pointer) int32 { return run(shared.BoundMin) }

//export bound_sum
func bound_sum(unsafe.Pointer) int32 { return run(shared.BoundSum) }

//export bound_range
func bound_range(unsafe.Pointer) int32 { return run(shared.BoundRange) }

//export bound_loop
func bound_loop(unsafe.Pointer) int32 { return run(shared.BoundLoop) }

//export bound_length
func bound_length(unsafe.Pointer) int32 { return run(shared.BoundLength) }

//export allocate_array
func allocate_array(unsafe.Pointer) int32 { return run(shared.AllocateArray) }

//export allocate_list
func allocate_list(unsafe.Pointer) int32 { return run(shared.AllocateList) }

//export allocate_returned
func allocate_returned(unsafe.Pointer) int32 { return run(shared.AllocateReturned) }

//export closures
func closures(unsafe.Pointer) int32 { return run(shared.Closures) }

//export arithmetic
func arithmetic(unsafe.Pointer) int32 { return run(shared.Arithmetic) }

//export compare_times
func compare_times(unsafe.Pointer) int32 { return run(shared.CompareTimes) }

//export multiply_wide
func multiply_wide(unsafe.Pointer) int32 { return run(shared.MultiplyWide) }

//export atomics
func atomics(unsafe.Pointer) int32 { return run(shared.Atomics) }
