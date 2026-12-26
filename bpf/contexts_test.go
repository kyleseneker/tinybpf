package bpf

import (
	"testing"
	"unsafe"
)

// TestContextUnions checks the members of the kernel's unions that are methods.
func TestContextUnions(t *testing.T) {
	ops, lookup, keys := &BpfSockOps{}, &BpfSkLookup{}, &BpfFlowKeys{}
	tests := []struct {
		name         string
		base, member unsafe.Pointer
		want         uintptr // the member's offset in the kernel's struct
	}{
		{"BpfSockOps.Reply", unsafe.Pointer(ops), unsafe.Pointer(ops.Reply()), 4},
		{"BpfSockOps.Replylong", unsafe.Pointer(ops), unsafe.Pointer(ops.Replylong()), 4},
		{"BpfSkLookup.Cookie", unsafe.Pointer(lookup), unsafe.Pointer(lookup.Cookie()), 0},
		{"BpfFlowKeys.Ipv4Src", unsafe.Pointer(keys), unsafe.Pointer(keys.Ipv4Src()), 16},
		{"BpfFlowKeys.Ipv4Dst", unsafe.Pointer(keys), unsafe.Pointer(keys.Ipv4Dst()), 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := uintptr(tt.member) - uintptr(tt.base); got != tt.want {
				t.Errorf("it is at offset %d, want %d", got, tt.want)
			}
		})
	}
}
