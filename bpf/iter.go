//go:build tinygo

package bpf

// iterNum is struct bpf_iter_num, the state of the kernel's iterator over a range of numbers.
type iterNum struct {
	_ uint64
}

func bpfKfuncBpfIterNumNew(it *iterNum, start, end int32) int32
func bpfKfuncBpfIterNumNext(it *iterNum) *int32
func bpfKfuncBpfIterNumDestroy(it *iterNum)

// For returns the numbers from start up to end, end excluded, for a range loop, as libbpf's bpf_for does:
//
//	for i := range bpf.For(0, n) {
//		sum += uint64(i)
//	}
//
// The kernel counts, so the verifier checks the loop's body as one that may run any number of times, not each pass over
// it. A range of more than 8,388,608 numbers gives none. It needs Linux 6.4 or later.
//
// The verifier does not know that i is in the range. An index of an array needs no check for it, since Go's own is one.
func For(start, end int32) func(yield func(i int32) bool) {
	return func(yield func(i int32) bool) {
		var it iterNum
		bpfKfuncBpfIterNumNew(&it, start, end)
		// bpf_for also checks each number against the range. The compiler would then drop a later check that the range
		// makes needless, which verifiers before Linux 6.8 need when end is a variable.
		for i := bpfKfuncBpfIterNumNext(&it); i != nil && yield(*i); i = bpfKfuncBpfIterNumNext(&it) {
		}
		bpfKfuncBpfIterNumDestroy(&it)
	}
}
