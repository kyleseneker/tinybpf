//go:build !tinygo

package bpf

// CoreTypeExists panics outside a BPF program; see core.go.
func CoreTypeExists[T any]() int32 { panic(errNotBPF) }
