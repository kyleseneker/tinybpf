//go:build !tinygo

package bpf

import "testing"

// task is an object of the kernel's.
type task struct {
	Pid int32
}

func TestKptrXchg(t *testing.T) {
	var k Kptr[task]
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"an object", func() { k.Xchg(&task{}) }},
		{"nothing", func() { k.Xchg(nil) }},
	})
}

func TestKptrLoad(t *testing.T) {
	held := &task{}
	tests := []struct {
		name string
		k    Kptr[task]
		want *task
	}{
		{"empty", Kptr[task]{}, nil},
		{"holds an object", Kptr[task]{ptr: held}, held},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.k.Load(); got != tt.want {
				t.Errorf("Load() = %p, want %p", got, tt.want)
			}
		})
	}
}
