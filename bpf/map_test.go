//go:build !tinygo

package bpf

import (
	"errors"
	"testing"
)

func TestMapMethods(t *testing.T) {
	var m Map[uint32, uint64]
	var k uint32
	var v uint64
	tests := []struct {
		name string
		call func()
	}{
		{"Lookup", func() { m.Lookup(&k) }},
		{"Update", func() { m.Update(&k, &v, Any) }},
		{"Delete", func() { m.Delete(&k) }},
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
