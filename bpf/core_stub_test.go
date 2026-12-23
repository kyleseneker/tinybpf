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
		{"CoreFieldExists", func() { CoreFieldExists(nil) }},
		{"CoreFieldSize", func() { CoreFieldSize(nil) }},
		{"CoreFieldOffset", func() { CoreFieldOffset(nil) }},
		{"CoreRead", func() { CoreRead(new(int32)) }},
		{"CoreReadBitfield", func() { CoreReadBitfield(nil) }},
		{"CoreTypeExists", func() { CoreTypeExists[struct{ Pid int32 }]() }},
		{"CoreTypeSize", func() { CoreTypeSize[struct{ Pid int32 }]() }},
		{"CoreEnumValue", func() { CoreEnumValue[int32]("a") }},
		{"CoreEnumValueExists", func() { CoreEnumValueExists[int32]("a") }},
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
