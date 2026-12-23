//go:build !tinygo

package bpf

import (
	"errors"
	"testing"
)

func TestAsmStub(t *testing.T) {
	tests := []struct {
		name string
		call func()
	}{
		{"CanLoop", func() { CanLoop() }},
		{"BarrierVar", func() { BarrierVar(1) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if err, _ := recover().(error); !errors.Is(err, errNotBPF) {
					t.Errorf("panic = %v, want errNotBPF", err)
				}
			}()
			tt.call()
		})
	}
}
