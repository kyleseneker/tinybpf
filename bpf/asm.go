//go:build tinygo

package bpf

// CanLoop reports whether the program can loop again, as libbpf's can_loop does. The kernel makes it false after 8,388,608
// passes, or on newer kernels a quarter of a second, so the verifier knows that a loop with it in its condition ends:
//
//	for bpf.CoreRead(&task.Pid) != 0 && bpf.CanLoop() {
//		task = bpf.CoreRead(&task.RealParent)
//	}
//
// It needs Linux 6.9 or later. Start a counter that a condition depends on from a package variable that is 0, not from a
// constant: the verifier follows the passes until one starts as an earlier one did.
func CanLoop() bool

// BarrierVar returns v, an integer or a pointer, of which the compiler then knows nothing, as after libbpf's barrier_var:
//
//	n = bpf.BarrierVar(n)
//	if n > 64 {
//		return 0
//	}
//
// A check of the result stays in the program, even one that the compiler could tell always passes, and the verifier could
// not.
func BarrierVar[T any](v T) T {
	barrierVar()
	return v
}

// barrierVar stands for the asm that tinybpf replaces a call to BarrierVar with; it is left only if BarrierVar is used
// other than by a call, which tinybpf reports.
func barrierVar()
