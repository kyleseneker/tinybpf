//go:build !tinygo

package bpf

import (
	"errors"
	"testing"
)

func TestCoreStub(t *testing.T) {
	tests := []struct {
		name string
		call func()
	}{
		{"CoreTypeExists", func() { CoreTypeExists[struct{ Pid int32 }]() }},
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
