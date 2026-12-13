//go:build !tinygo

package bpf

// KsymExists panics outside a BPF program; see ksym.go.
func KsymExists[T any](T) bool { panic(errNotBPF) }
