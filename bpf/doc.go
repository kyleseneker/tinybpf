// Package bpf declares the kernel's BPF helpers, program contexts, map definitions, and register layouts for BPF
// programs written in Go and built with tinybpf: the Go counterpart of the kernel's linux/bpf.h and libbpf's
// bpf_helpers.h and bpf_tracing.h.
//
// Use it from the program's TinyGo-only source file:
//
//	var events = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 1 << 24}
//
//	//export handle_exec
//	func handle_exec(ctx unsafe.Pointer) int32 {
//		pid := uint32(bpf.GetCurrentPidTgid() >> 32)
//		// ...
//	}
//
// The helpers are declared without a body, and tinybpf rewrites each call into a call of the kernel helper, so they
// work only in programs it builds. Under the standard Go toolchain they panic, which lets go vet, gopls, and tests
// load packages that import this one.
//
// Kfuncs and the kernel structs read with CO-RE are declared in the program itself, as bpfKfunc functions and
// bpfCore types; see docs/writing-go-for-ebpf.md.
package bpf
