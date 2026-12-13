//go:build tinygo

package bpf

// KsymExists reports whether the kernel the program is loaded on has sym, a kfunc, such as bpfKfuncBpfTaskFromPid, or
// the address of a //go:extern kernel symbol, as libbpf's bpf_ksym_exists does. tinybpf makes sym weak, so a loader
// gives it the address 0 when the kernel lacks it instead of failing the load, and the verifier skips the code a false
// KsymExists guards.
func KsymExists[T any](sym T) bool { return ksymExists() }

// ksymExists stands for a KsymExists check, whose call tinybpf replaces with a comparison of the symbol's address with
// 0; it is left only if the check is used other than by a call, which tinybpf reports.
func ksymExists() bool
