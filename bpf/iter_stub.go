//go:build !tinygo

package bpf

// For panics outside a BPF program; see iter.go.
func For(_, _ int32) func(yield func(i int32) bool) { panic(errNotBPF) }
