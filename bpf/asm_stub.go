//go:build !tinygo

package bpf

// CanLoop panics outside a BPF program; see asm.go.
func CanLoop() bool { panic(errNotBPF) }

// BarrierVar panics outside a BPF program; see asm.go.
func BarrierVar[T any](T) T { panic(errNotBPF) }
