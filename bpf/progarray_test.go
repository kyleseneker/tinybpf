//go:build !tinygo

package bpf

import "testing"

func TestProgArrayTailCall(t *testing.T) {
	var p ProgArray
	runNotBPF(t, []struct {
		name string
		call func()
	}{
		{"index", func() { p.TailCall(nil, 0) }},
		{"index past the programs", func() { p.TailCall(nil, 7) }},
	})
}
