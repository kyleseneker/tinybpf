//go:build !tinygo

package bpf

import "testing"

// lockedValue is a map value that holds a lock, as a value with a bpf_spin_lock field does.
type lockedValue struct {
	Lock  BpfSpinLock
	Count uint64
}

func TestBpfSpinLockLock(t *testing.T) {
	var l BpfSpinLock
	var v lockedValue
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"lock", func() { l.Lock() }},
		{"lock in a map value", func() { v.Lock.Lock() }},
	})
}

func TestBpfSpinLockUnlock(t *testing.T) {
	var l BpfSpinLock
	var v lockedValue
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"lock", func() { l.Unlock() }},
		{"lock in a map value", func() { v.Lock.Unlock() }},
	})
}
