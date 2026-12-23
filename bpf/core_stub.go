//go:build !tinygo

package bpf

import "unsafe"

// CoreFieldExists panics outside a BPF program; see core.go.
func CoreFieldExists(unsafe.Pointer) int32 { panic(errNotBPF) }

// CoreFieldSize panics outside a BPF program; see core.go.
func CoreFieldSize(unsafe.Pointer) uint32 { panic(errNotBPF) }

// CoreFieldOffset panics outside a BPF program; see core.go.
func CoreFieldOffset(unsafe.Pointer) uint32 { panic(errNotBPF) }

// CoreRead panics outside a BPF program; see core.go.
func CoreRead[T any](*T) T { panic(errNotBPF) }

// CoreReadBitfield panics outside a BPF program; see core.go.
func CoreReadBitfield(unsafe.Pointer) uint64 { panic(errNotBPF) }

// CoreTypeExists panics outside a BPF program; see core.go.
func CoreTypeExists[T any]() int32 { panic(errNotBPF) }

// CoreTypeSize panics outside a BPF program; see core.go.
func CoreTypeSize[T any]() uint32 { panic(errNotBPF) }

// CoreEnumValue panics outside a BPF program; see core.go.
func CoreEnumValue[T any](string) int64 { panic(errNotBPF) }

// CoreEnumValueExists panics outside a BPF program; see core.go.
func CoreEnumValueExists[T any](string) int64 { panic(errNotBPF) }
